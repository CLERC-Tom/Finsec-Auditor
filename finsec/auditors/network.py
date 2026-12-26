from finsec.auditors import firewall, sysctl
from finsec.auditors.model import Check, Severity

KERNEL = "DORA Art. 9(4)(b) | ISO/IEC 27001:2022 A.8.20 | CIS: network kernel parameters"
PERSIST = "in a file under /etc/sysctl.d, then run sysctl --system."
OFF = ("0",)
ON = ("1",)

CHECKS = (
    Check("FW-001", "A host firewall is active", Severity.CRITICAL,
          "Without packet filtering every listening service is reachable from the network. The check passes when "
          "UFW or firewalld is active, or when nftables or iptables drops incoming packets by default for both IPv4 "
          "and IPv6. A drop on one version only, or an accept policy with rules, is reported as unknown.",
          "Enable a default deny policy for incoming traffic, for example ufw default deny incoming, ufw allow "
          "ssh, ufw enable.",
          "DORA Art. 9(4)(b) | ISO/IEC 27001:2022 A.8.20 | CIS: host based firewall", firewall.state),
    Check("NET-001", "IP forwarding is disabled", Severity.MEDIUM,
          "A host that forwards packets acts as a router and can bridge networks that should stay apart. "
          "Routers, VPN gateways and container hosts need forwarding: accept the finding there with a reason.",
          "Set net.ipv4.ip_forward = 0 and net.ipv6.conf.all.forwarding = 0 " + PERSIST, KERNEL,
          sysctl.expect({"net.ipv4.ip_forward": OFF, "net.ipv6.conf.all.forwarding": OFF})),
    Check("NET-002", "ICMP redirects are neither accepted nor sent", Severity.MEDIUM,
          "A forged ICMP redirect can divert the traffic of the host through an attacker. The all and default "
          "values are checked, as hardening baselines do. Interfaces that already exist keep their own value.",
          "Set accept_redirects = 0 for net.ipv4.conf and net.ipv6.conf (all and default) and send_redirects = 0 "
          "for net.ipv4.conf (all and default) " + PERSIST, KERNEL,
          sysctl.expect({
              "net.ipv4.conf.all.accept_redirects": OFF, "net.ipv4.conf.default.accept_redirects": OFF,
              "net.ipv6.conf.all.accept_redirects": OFF, "net.ipv6.conf.default.accept_redirects": OFF,
              "net.ipv4.conf.all.send_redirects": OFF, "net.ipv4.conf.default.send_redirects": OFF,
          })),
    Check("NET-003", "Source routed packets are rejected", Severity.MEDIUM,
          "Source routing lets the sender choose the path of a packet and bypass filtering. For IPv4 the all "
          "value must be on for any interface to accept such packets, so it is the value checked.",
          "Set net.ipv4.conf.all.accept_source_route = 0 and net.ipv6.conf.all.accept_source_route = 0 " + PERSIST,
          KERNEL,
          sysctl.expect({"net.ipv4.conf.all.accept_source_route": OFF,
                         "net.ipv6.conf.all.accept_source_route": ("0", "-1")})),
    Check("NET-004", "Strict reverse path filtering is enabled", Severity.MEDIUM,
          "Reverse path filtering drops packets whose source address could not be reached through the interface "
          "they came from, which blocks spoofing. The kernel uses the higher of the all and interface values, so "
          "an interface set to 2 stays loose: all and default are checked. Loose mode (2) is reported as a "
          "failure: it is only needed with asymmetric routing, and several distributions ship it as their "
          "default.",
          "Set net.ipv4.conf.all.rp_filter = 1 and net.ipv4.conf.default.rp_filter = 1 " + PERSIST, KERNEL,
          sysctl.expect({"net.ipv4.conf.all.rp_filter": ON, "net.ipv4.conf.default.rp_filter": ("0", "1")})),
    Check("NET-005", "TCP SYN cookies are enabled", Severity.MEDIUM,
          "SYN cookies keep the host answering during a SYN flood. The kernel default is 1.",
          "Set net.ipv4.tcp_syncookies = 1 " + PERSIST, KERNEL,
          sysctl.expect({"net.ipv4.tcp_syncookies": ("1", "2")})),
    Check("NET-006", "Martian packets are logged", Severity.LOW,
          "Packets with an impossible source address reveal spoofing or a routing fault. Logging is on for an "
          "interface as soon as the all value is 1.",
          "Set net.ipv4.conf.all.log_martians = 1 " + PERSIST,
          "DORA Art. 10 | ISO/IEC 27001:2022 A.8.15 | CIS: network kernel parameters",
          sysctl.expect({"net.ipv4.conf.all.log_martians": ON})),
)
