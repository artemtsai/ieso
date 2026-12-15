/**
 * @file proc_fds.cpp
 * @brief libproc reads of a process's sockets, pipes and files for the asset graph.
 */
#include "ieso/macos/proc_fds.hpp"

#include <arpa/inet.h>
#include <libproc.h>
#include <netinet/in.h>
#include <pwd.h>
#include <sys/proc_info.h>
#include <sys/socket.h>

#include <array>
#include <vector>

namespace ieso::macos {
namespace {

/**
 * @brief Address text of an in_sockinfo side.
 * @param[in] ini Socket info. @param[in] foreign True for the remote side. @param[out] out Text.
 * @return SRESULT::Ok.
 */
SRESULT addr_text(const in_sockinfo& ini, bool foreign, std::string& out) {
  std::array<char, INET6_ADDRSTRLEN> buf{};
  if ((ini.insi_vflag & INI_IPV4) != 0) {
    const in_addr a = foreign ? ini.insi_faddr.ina_46.i46a_addr4 : ini.insi_laddr.ina_46.i46a_addr4;
    (void)inet_ntop(AF_INET, &a, buf.data(), buf.size());  // fixed-size buffer: cannot fail for AF_INET
  } else {
    const in6_addr a = foreign ? ini.insi_faddr.ina_6 : ini.insi_laddr.ina_6;
    (void)inet_ntop(AF_INET6, &a, buf.data(), buf.size());  // same for AF_INET6
  }
  out = buf.data();
  return SRESULT::Ok;
}

}  // namespace

SRESULT read_proc_record(pid_t pid, ProcRecord& out) {
  proc_bsdinfo bsd{};
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, sizeof(bsd)) != static_cast<int>(sizeof(bsd))) {
    return SRESULT::NotFound;
  }
  ProcRecord r;
  r.pid = pid;
  r.ppid = static_cast<std::int64_t>(bsd.pbi_ppid);
  r.uid = static_cast<std::int64_t>(bsd.pbi_uid);

  const int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
  if (bytes > 0) {
    std::vector<proc_fdinfo> fds(static_cast<std::size_t>(bytes) / sizeof(proc_fdinfo));
    const int got = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), static_cast<int>(fds.size() * sizeof(proc_fdinfo)));
    const std::size_t n = got > 0 ? std::min(static_cast<std::size_t>(got) / sizeof(proc_fdinfo), kMaxGraphFds) : 0;
    for (std::size_t i = 0; i < n; ++i) {
      const proc_fdinfo& fd = fds[i];
      if (fd.proc_fdtype == PROX_FDTYPE_SOCKET) {
        socket_fdinfo si{};
        if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si)) != static_cast<int>(sizeof(si))) continue;
        SockRec s;
        if (si.psi.soi_family == AF_UNIX) {
          s.unix_domain = true;
          s.pcb = si.psi.soi_pcb;
          s.conn_pcb = si.psi.soi_proto.pri_un.unsi_conn_pcb;
        } else if ((si.psi.soi_family == AF_INET || si.psi.soi_family == AF_INET6) && si.psi.soi_kind == SOCKINFO_TCP) {
          const in_sockinfo& ini = si.psi.soi_proto.pri_tcp.tcpsi_ini;
          s.tcp = true;
          s.lport = ntohs(static_cast<std::uint16_t>(ini.insi_lport));
          s.rport = ntohs(static_cast<std::uint16_t>(ini.insi_fport));
          HS_RETURN_IF_FAILED(addr_text(ini, false, s.laddr));
          HS_RETURN_IF_FAILED(addr_text(ini, true, s.raddr));
        } else {
          continue;  // UDP and other families: not graphed
        }
        r.sockets.push_back(std::move(s));
      } else if (fd.proc_fdtype == PROX_FDTYPE_PIPE) {
        pipe_fdinfo pi{};
        if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDPIPEINFO, &pi, sizeof(pi)) != static_cast<int>(sizeof(pi))) continue;
        r.pipes.push_back({pi.pipeinfo.pipe_handle, pi.pipeinfo.pipe_peerhandle});
      } else if (fd.proc_fdtype == PROX_FDTYPE_VNODE) {
        vnode_fdinfowithpath vi{};
        if (proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDVNODEPATHINFO, &vi, sizeof(vi)) != static_cast<int>(sizeof(vi))) {
          continue;
        }
        if (vi.pvip.vip_vi.vi_type != 1 /* VREG */ || vi.pvip.vip_path[0] == '\0') continue;
        r.files.emplace_back(vi.pvip.vip_path);
      }
    }
  }
  out = std::move(r);
  return SRESULT::Ok;
}

SRESULT user_name(std::int64_t uid, std::string& out) {
  passwd pw{};
  passwd* res = nullptr;
  std::vector<char> buf(16 * 1024);  // enough for directory records
  if (getpwuid_r(static_cast<uid_t>(uid), &pw, buf.data(), buf.size(), &res) != 0 || res == nullptr ||
      res->pw_name == nullptr) {
    return SRESULT::NotFound;
  }
  out = res->pw_name;
  return SRESULT::Ok;
}

}  // namespace ieso::macos
