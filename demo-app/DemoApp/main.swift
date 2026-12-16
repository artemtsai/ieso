// DemoApp: a small "business-critical" macOS app with fault switches. Its window is titled "Robot": it plays the
// controller of a robot, whose actions (Behavior group) the sensor sees in the app's own log (FR-20).
// The sensor observes it only from the outside (we pretend we do not own this source).
//
// Faults (buttons, or CLI for automation:  DemoApp --fault <name> [--after <seconds>]):
//   hang        block the main thread for 30 s (simulated deadlock / sync network call on the UI thread)
//   crash       write through a bad pointer -> EXC_BAD_ACCESS / SIGSEGV
//   leak        retain +20 MB/s until quit
//   network     call the backend, log the error, show "Cannot reach server". With
//               --backend URL --backend-ca PEM [--proxy http://host:port] the app pins its backend CA and calls
//               through the proxy (like a corporate laptop); a TLS-inspecting proxy then breaks the pinned chain.
//               Without --backend it calls an unroutable host.
//   permission  read a privacy-protected file, log the error, show "Permission denied"
//
// Watched file (FR-19), a separate group: choose a file (or pass --watch-file PATH). DemoApp writes the choice to
// ~/Library/Application Support/ieso/file-watch.json, a stand-in for a watch policy an admin would push from the
// control plane; the sensor reads that file, never DemoApp itself. The touch buttons access the file from DemoApp,
// and any other process (cat, an editor, Finder) is detected the same way.

import AppKit
import os

let appLog = Logger(subsystem: "com.ieso.demoapp", category: "app")
/// Robot actions. The sensor's Behavior Detector reads "robot action: <name>" lines in this category (FR-20).
let robotLog = Logger(subsystem: "com.ieso.demoapp", category: "behavior")
let netLog = Logger(subsystem: "com.ieso.demoapp", category: "network")
let aiLog = Logger(subsystem: "com.ieso.demoapp", category: "ai")

/// Pins the backend's own CA (anchor-only trust), like apps that ship their backend certificate.
final class PinnedTrust: NSObject, URLSessionDelegate {
    let anchor: SecCertificate
    var lastFailure: String?
    init(anchor: SecCertificate) { self.anchor = anchor }
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil); return
        }
        SecTrustSetAnchorCertificates(trust, [anchor] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            let why = error.map { CFErrorCopyDescription($0) as String } ?? "untrusted certificate"
            lastFailure = "TLS certificate for \(challenge.protectionSpace.host) is not trusted (\(why))"
            netLog.error("TLS trust failure for \(challenge.protectionSpace.host, privacy: .public): \(why, privacy: .public)")
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

func argument(_ name: String) -> String? {
    let args = CommandLine.arguments
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    return args[i + 1]
}

func loadCertificate(_ path: String) -> SecCertificate? {
    guard let pem = try? String(contentsOfFile: path, encoding: .utf8) else { return nil }
    let b64 = pem.components(separatedBy: "\n").filter { !$0.hasPrefix("-----") }.joined()
    guard let der = Data(base64Encoded: b64) else { return nil }
    return SecCertificateCreateWithData(nil, der as CFData)
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    var status: NSTextField!
    var leaked: [Data] = []
    var leakTimer: Timer?
    var heartbeat: Timer?
    var leakBytes = 0
    var watchedPath: String?
    var watchedLabel: NSTextField!
    var watchStatus: NSTextField!
    var touchButtons: [NSButton] = []
    var behaviorStatus: NSTextField!
    var aiStatus: NSTextField!
    /// One long-lived session, so the connection to the AI API stays open between calls (the sensor's network
    /// pass sees open connections only).
    lazy var aiSession = URLSession(configuration: .default)

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildWindow()
        appLog.info("DemoApp \(Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?", privacy: .public) started")
        loadWatchedFile()
        heartbeat = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { _ in
            appLog.debug("heartbeat: ui ok, leaked=\(self.leakBytes, privacy: .public) bytes")  // visible only when escalated
        }
        scheduleFaultFromArguments()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    // MARK: UI

    private func buildWindow() {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 740),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Robot"
        let root = NSStackView()
        root.orientation = .vertical
        root.alignment = .leading
        root.spacing = 14
        root.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)

        // Global status first: large, green while healthy, red after a fault (see setStatus).
        status = NSTextField(labelWithString: "Healthy")
        status.font = NSFont.systemFont(ofSize: 22, weight: .semibold)
        status.textColor = .systemGreen
        root.addArrangedSubview(status)

        // Group 1: the robot's behavior (FR-20).
        let behaviorStack = column()
        behaviorStack.addArrangedSubview(row([NSButton(title: "Turn Left", target: self, action: #selector(turnLeft)),
                                              NSButton(title: "Turn Right", target: self, action: #selector(turnRight))]))
        behaviorStatus = NSTextField(labelWithString: "No action yet")
        behaviorStatus.textColor = .secondaryLabelColor
        behaviorStack.addArrangedSubview(behaviorStatus)
        root.addArrangedSubview(group("Behavior", behaviorStack))

        // Group 2: the app's own faults.
        let faultStack = column()
        let faults: [(String, Selector)] = [
            ("Hang main thread (30 s)", #selector(faultHang)),
            ("Crash (EXC_BAD_ACCESS)", #selector(faultCrash)),
            ("Leak memory (+20 MB/s)", #selector(faultLeak)),
            ("Network failure", #selector(faultNetwork)),
            ("Permission denied", #selector(faultPermission)),
            ("Burn CPU (90 s)", #selector(faultBurnCPU)),
        ]
        for (title, action) in faults {
            faultStack.addArrangedSubview(NSButton(title: title, target: self, action: action))
        }
        root.addArrangedSubview(group("Cyber Security", faultStack))

        // Group 3: the watched file (FR-19).
        let fileStack = column()
        let note = NSTextField(wrappingLabelWithString:
            "Demo control panel: stands in for a watch policy from the admin. Any process touching this file is a detection.")
        note.font = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize)
        note.textColor = .secondaryLabelColor
        note.preferredMaxLayoutWidth = 440
        fileStack.addArrangedSubview(note)
        watchedLabel = NSTextField(labelWithString: "No file chosen")
        watchedLabel.lineBreakMode = .byTruncatingMiddle
        watchedLabel.widthAnchor.constraint(lessThanOrEqualToConstant: 440).isActive = true
        fileStack.addArrangedSubview(row([NSButton(title: "Choose file…", target: self, action: #selector(chooseFile)),
                                          watchedLabel]))
        let touches: [(String, Selector)] = [
            ("Read it", #selector(touchRead)),
            ("Append a line", #selector(touchAppend)),
            ("Change permissions", #selector(touchPermissions)),
            ("Rename and restore", #selector(touchRename)),
            ("Delete and restore", #selector(touchDelete)),
        ]
        touchButtons = touches.map { NSButton(title: $0.0, target: self, action: $0.1) }
        fileStack.addArrangedSubview(row(Array(touchButtons[0..<3])))
        fileStack.addArrangedSubview(row(Array(touchButtons[3..<5])))
        watchStatus = NSTextField(labelWithString: "Not protected")
        watchStatus.textColor = .secondaryLabelColor
        fileStack.addArrangedSubview(watchStatus)
        root.addArrangedSubview(group("Data Protection", fileStack))

        // Group 4: an AI assistant inside the app (FR-24): the sensor classifies the app as an AI workload from its
        // traffic to an AI API, then reports the programs it runs as tools.
        let aiStack = column()
        aiStack.addArrangedSubview(row([NSButton(title: "Start AI workload", target: self, action: #selector(startAIWorkload)),
                                        NSButton(title: "Ask AI (30 s)", target: self, action: #selector(askAI)),
                                        NSButton(title: "Use tools", target: self, action: #selector(useTools))]))
        aiStatus = NSTextField(labelWithString: "Assistant idle")
        aiStatus.textColor = .secondaryLabelColor
        aiStack.addArrangedSubview(aiStatus)
        root.addArrangedSubview(group("AI Assistant", aiStack))

        window.contentView = root
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    private func column() -> NSStackView {
        let s = NSStackView()
        s.orientation = .vertical
        s.alignment = .leading
        s.spacing = 8
        return s
    }

    private func row(_ views: [NSView]) -> NSStackView {
        let s = NSStackView(views: views)
        s.orientation = .horizontal
        s.spacing = 8
        return s
    }

    private func group(_ title: String, _ content: NSView) -> NSBox {
        let box = NSBox()
        box.title = title
        box.contentViewMargins = NSSize(width: 12, height: 10)
        box.contentView = content
        box.widthAnchor.constraint(equalToConstant: 480).isActive = true
        return box
    }

    private func scheduleFaultFromArguments() {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "--fault"), i + 1 < args.count else { return }
        let fault = args[i + 1]
        var delay = 3.0
        if let j = args.firstIndex(of: "--after"), j + 1 < args.count, let d = Double(args[j + 1]) { delay = d }
        appLog.info("fault '\(fault, privacy: .public)' scheduled in \(delay, privacy: .public) s")
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            switch fault {
            case "hang": self.faultHang()
            case "crash": self.faultCrash()
            case "leak": self.faultLeak()
            case "network": self.faultNetwork()
            case "permission": self.faultPermission()
            case "power": self.faultBurnCPU()
            case "turn-left": self.turnLeft()
            case "turn-right": self.turnRight()
            case "ai": self.startAIWorkload()
            default: appLog.error("unknown fault '\(fault, privacy: .public)'")
            }
        }
    }

    private func showError(_ title: String, _ detail: String) {
        status.stringValue = title
        status.textColor = .systemRed
        let alert = NSAlert()
        alert.alertStyle = .critical
        alert.messageText = title
        alert.informativeText = detail
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }

    // MARK: Watched file (FR-19)

    /// Where the sensor reads the demo watch policy (a stand-in for a control-plane policy).
    private var policyURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/ieso/file-watch.json")
    }

    private func loadWatchedFile() {
        if let path = argument("--watch-file") {
            setWatchedFile(path)
        } else if let data = try? Data(contentsOf: policyURL),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let paths = json["paths"] as? [String], let first = paths.first {
            showWatched(first)
        } else {
            showWatched(nil)
        }
    }

    private func showWatched(_ path: String?) {
        watchedPath = path
        watchedLabel.stringValue = path ?? "No file chosen"
        touchButtons.forEach { $0.isEnabled = path != nil }
        watchStatus.stringValue = path == nil ? "Not protected" : "Protected"
    }

    private func setWatchedFile(_ path: String) {
        do {
            try FileManager.default.createDirectory(at: policyURL.deletingLastPathComponent(),
                                                    withIntermediateDirectories: true)
            let json = try JSONSerialization.data(withJSONObject: ["paths": [path]], options: [.prettyPrinted])
            try json.write(to: policyURL, options: .atomic)
            appLog.info("watch policy set (sensor picks it up within a second)")
            showWatched(path)
        } catch {
            appLog.error("cannot write the watch policy: \(error.localizedDescription, privacy: .public)")
            showError("Cannot set the watched file", error.localizedDescription)
        }
    }

    @objc func chooseFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the file to watch. Any process that touches it shows up in Grafana."
        if panel.runModal() == .OK, let url = panel.url { setWatchedFile(url.path) }
    }

    private func touched(_ what: String) {
        let time = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        watchStatus.stringValue = "Protected · last touched by Robot: \(what) at \(time)"
    }

    private func withWatched(_ what: String, _ body: (URL) throws -> Void) {
        guard let path = watchedPath else { return }
        do {
            try body(URL(fileURLWithPath: path))
            touched(what)
        } catch {
            showError("Could not \(what) the watched file", error.localizedDescription)
        }
    }

    @objc func touchRead() { withWatched("read") { _ = try Data(contentsOf: $0) } }

    @objc func touchAppend() {
        withWatched("append") { url in
            let handle = try FileHandle(forWritingTo: url)
            defer { try? handle.close() }
            try handle.seekToEnd()
            try handle.write(contentsOf: Data("touched by DemoApp at \(Date())\n".utf8))
        }
    }

    @objc func touchPermissions() {
        withWatched("chmod") { url in
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            let mode = (attrs[.posixPermissions] as? NSNumber)?.uint16Value ?? 0o644
            let flipped = mode ^ 0o040  // toggle group-read
            try FileManager.default.setAttributes([.posixPermissions: NSNumber(value: flipped)], ofItemAtPath: url.path)
        }
    }

    @objc func touchRename() {
        withWatched("rename") { url in
            let bak = url.appendingPathExtension("bak")
            try FileManager.default.moveItem(at: url, to: bak)
            try FileManager.default.moveItem(at: bak, to: url)
        }
    }

    @objc func touchDelete() {
        withWatched("delete") { url in
            let content = try Data(contentsOf: url)
            try FileManager.default.removeItem(at: url)
            try content.write(to: url)
        }
    }

    // MARK: Behavior (FR-20)

    private func robot(_ action: String, _ label: String) {
        robotLog.notice("robot action: \(action, privacy: .public)")  // the sensor's Behavior Detector reads this line
        let time = DateFormatter.localizedString(from: Date(), dateStyle: .none, timeStyle: .medium)
        behaviorStatus.stringValue = "Last action: \(label) at \(time)"
    }

    @objc func turnLeft() { robot("turn_left", "turn left") }

    @objc func turnRight() { robot("turn_right", "turn right") }

    // MARK: AI assistant (FR-24)

    /// Ten small calls to Anthropic's API over 30 s, without an API key: each is refused (401), and no account data
    /// is sent. The traffic is what the sensor sees: an app talking to a known AI API host. Behind the AI tap
    /// (scripts/ai_tap.sh on, sensor --ai-inference-text) each prompt shows up as inference text, with the 401 reply.
    static let aiPrompts = [
        "Plan the robot's next move around the obstacle on the left.",
        "Summarize today's robot log in three bullet points.",
        "Which joint is drawing the most power right now?",
        "Write a short status note for the operator about the last turn.",
        "Suggest a safer route back to the charging dock.",
        "Explain why the robot paused for two seconds at 10:42.",
        "Draft a maintenance reminder for the left wheel motor.",
        "Compare this morning's battery drain with yesterday's.",
        "List three checks to run before the next demo.",
        "Translate the operator's last instruction into robot commands.",
    ]
    @objc func askAI() {
        aiStatus.stringValue = "Asking the AI…"
        aiLog.info("assistant: asking the AI API")
        for i in 0..<10 {
            DispatchQueue.main.asyncAfter(deadline: .now() + Double(i) * 3) { [weak self] in
                guard let self else { return }
                var request = URLRequest(url: URL(string: "https://api.anthropic.com/v1/messages")!)
                request.httpMethod = "POST"
                request.timeoutInterval = 10
                request.setValue("application/json", forHTTPHeaderField: "Content-Type")
                request.setValue("2023-06-01", forHTTPHeaderField: "anthropic-version")
                request.httpBody = try? JSONSerialization.data(withJSONObject: [
                    "model": "claude-opus-5-5", "max_tokens": 64,
                    // ~1 KB of context keeps each call above the sensor's keep-alive threshold (600 B per interval).
                    "system": "You are the DemoApp robot assistant. Answer briefly. Robot telemetry: "
                        + String(repeating: "joint ok, battery nominal, path clear; ", count: 22),
                    "messages": [["role": "user", "content": AppDelegate.aiPrompts[i]]]])
                self.aiSession.dataTask(with: request) { _, response, error in
                    let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                    aiLog.info("assistant: call \(i + 1, privacy: .public) answered \(code, privacy: .public)")
                    DispatchQueue.main.async {
                        self.aiStatus.stringValue = error != nil
                            ? "AI API unreachable: \(error!.localizedDescription)"
                            : "Call \(i + 1)/10 answered \(code) (no API key: refused, as intended)"
                    }
                }.resume()
            }
        }
    }

    /// The whole story in one click: ask first (that makes the app an AI workload), then run tools 20 s later,
    /// while it is still talking to the API. Workload started, inference and new tools all follow.
    @objc func startAIWorkload() {
        askAI()
        aiStatus.stringValue = "AI workload running: asking now, tools in 20 s"
        DispatchQueue.main.asyncAfter(deadline: .now() + 20) { [weak self] in self?.useTools() }
    }

    /// Programs an assistant would run for the user: each one is a new tool of the app's AI workload.
    /// The assistant's tools: a few programs, and file work in its own folder (Application Support/DemoApp/ai),
    /// so `--ai-files` shows reads, writes, a rename and a delete. Run one after another, off the main thread.
    @objc func useTools() {
        let fm = FileManager.default
        let base = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("DemoApp/ai", isDirectory: true)
        try? fm.createDirectory(at: base, withIntermediateDirectories: true)
        let notes = base.appendingPathComponent("notes.md")
        let copy = base.appendingPathComponent("hosts.txt").path
        let moved = base.appendingPathComponent("hosts.bak").path
        let tools: [[String]] = [["/usr/bin/git", "--version"], ["/bin/ls", "-l", "/tmp"],
                                 ["/bin/cat", "/etc/hosts"], ["/bin/cp", "/etc/hosts", copy],
                                 ["/bin/mv", copy, moved], ["/bin/rm", "-f", moved],
                                 ["/usr/bin/curl", "-s", "-m", "3", "-o", "/dev/null", "https://www.apple.com"]]
        aiStatus.stringValue = "Running git, ls, cat, cp, mv, rm and curl…"
        DispatchQueue.global(qos: .utility).async {
            let line = "- \(ISO8601DateFormatter().string(from: Date())): asked the assistant to tidy the hosts notes\n"
            if let h = try? FileHandle(forWritingTo: notes) {  // the app's own write
                h.seekToEndOfFile()
                h.write(line.data(using: .utf8)!)
                try? h.close()
            } else {
                try? line.write(to: notes, atomically: false, encoding: .utf8)
            }
            for argv in tools {
                let p = Process()
                p.executableURL = URL(fileURLWithPath: argv[0])
                p.arguments = Array(argv.dropFirst())
                p.standardOutput = FileHandle.nullDevice
                p.standardError = FileHandle.nullDevice
                do {
                    try p.run()
                    p.waitUntilExit()
                } catch { aiLog.error("assistant: \(argv[0], privacy: .public) failed: \(error)") }
            }
            DispatchQueue.main.async { self.aiStatus.stringValue = "Ran git, ls, cat, cp, mv, rm and curl" }
            aiLog.info("assistant: ran tools")
        }
    }

    // MARK: Faults

    @objc func faultHang() {
        appLog.error("syncing ledger on the main thread (this blocks the UI)")
        Thread.sleep(forTimeInterval: 30)  // simulated deadlock / blocking I/O on the main thread
        appLog.info("ledger sync finished")
    }

    @objc func faultCrash() {
        appLog.fault("applying settings from corrupted cache")
        let bad = UnsafeMutablePointer<Int>(bitPattern: 0x8)!
        bad.pointee = 42  // EXC_BAD_ACCESS (SIGSEGV) at 0x8
    }

    /// Spins one background thread at 100 % of a core for 90 s: the all-process mode's power rule
    /// (> 10 % CPU sustained over 60 s) raises a Power incident, and it ends when the burn stops.
    @objc func faultBurnCPU() {
        appLog.error("image re-indexing loop started (burns a CPU core for 90 s)")
        status.stringValue = "Burning CPU..."
        status.textColor = .systemOrange
        DispatchQueue.global(qos: .userInitiated).async {
            let end = Date().addingTimeInterval(90)
            var x = 0.0
            while Date() < end { x = (x + 1.000_001).truncatingRemainder(dividingBy: 1_000) }
            appLog.info("re-indexing loop finished (\(x, privacy: .public))")
            DispatchQueue.main.async {
                self.status.stringValue = "Healthy"
                self.status.textColor = .systemGreen
            }
        }
    }

    @objc func faultLeak() {
        guard leakTimer == nil else { return }
        appLog.error("image cache eviction disabled (leak starts)")
        status.stringValue = "Leaking..."
        status.textColor = .systemOrange
        leakTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in
            guard let self else { return }
            self.leaked.append(Data(repeating: 0xAB, count: 2 * 1024 * 1024))  // touched, so it becomes resident
            self.leakBytes += 2 * 1024 * 1024
        }
    }

    @objc func faultNetwork() {
        let url = URL(string: argument("--backend") ?? "https://10.255.255.1/api/v1/health")!
        var request = URLRequest(url: url)
        request.timeoutInterval = 6
        let config = URLSessionConfiguration.ephemeral
        if let proxy = argument("--proxy"), let p = URL(string: proxy), let host = p.host {
            config.connectionProxyDictionary = [
                kCFNetworkProxiesHTTPSEnable as String: 1,
                kCFNetworkProxiesHTTPSProxy as String: host,
                kCFNetworkProxiesHTTPSPort as String: p.port ?? 8080,
                // Corporate gateways proxy everything; CFNetwork would otherwise bypass localhost.
                kCFNetworkProxiesExceptionsList as String: [String](),
                kCFNetworkProxiesExcludeSimpleHostnames as String: 0,
            ]
            netLog.info("using HTTPS proxy \(proxy, privacy: .public)")
        }
        var pinned: PinnedTrust?
        if let caPath = argument("--backend-ca"), let anchor = loadCertificate(caPath) {
            pinned = PinnedTrust(anchor: anchor)
        }
        let delegate: URLSessionDelegate? = pinned
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        netLog.info("calling backend \(url.absoluteString, privacy: .public)")
        session.dataTask(with: request) { data, response, error in
            if error == nil, let http = response as? HTTPURLResponse, http.statusCode == 200 {
                netLog.info("backend sync ok (\(data?.count ?? 0, privacy: .public) bytes)")
                DispatchQueue.main.async {
                    self.status.stringValue = "Synced"
                    self.status.textColor = .systemGreen
                }
                return
            }
            let message = pinned?.lastFailure ?? error?.localizedDescription ?? "unexpected response"
            netLog.error("backend unreachable: \(message, privacy: .public)")
            DispatchQueue.main.async { self.showError("Cannot reach server", "Sync failed: \(message)") }
        }.resume()
    }

    @objc func faultPermission() {
        let path = NSHomeDirectory() + "/Library/Messages/chat.db"
        do {
            _ = try Data(contentsOf: URL(fileURLWithPath: path))
            appLog.info("read protected file (Full Disk Access granted?)")
        } catch {
            appLog.error("cannot open \(path, privacy: .public): \(error.localizedDescription, privacy: .public)")
            showError("Permission denied", "Could not open \(path). \(error.localizedDescription)")
        }
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.regular)
app.run()
