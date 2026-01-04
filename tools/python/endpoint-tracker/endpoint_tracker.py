#!/usr/bin/env python3

"""
Endpoint Tracker
----------------

Given the last 4 hex digits of a MAC address, this tool:

1. Queries Cisco ISE for the endpoint/session:
   - full MAC
   - IP address (if available)
   - NAS IP (switch)
   - NAS port
   - profile / authz result

2. Logs into the NAS switch:
   - checks MAC table
   - shows interface config and status
   - checks SVI for the VLAN (if known)

3. Tries to ping the endpoint IP.

NOTE: ISE API details (URLs, JSON structure) MUST be customized for your environment.
"""

import argparse
import sys
from dataclasses import dataclass
from typing import Optional, List

import requests
from netmiko import ConnectHandler


# ---------- CONFIG: EDIT FOR YOUR ENVIRONMENT ---------- #

ISE_BASE_URL = "https://your-ise.example.com:9060"  # ERS base or pxGrid proxy
ISE_USERNAME = "ise_api_user"
ISE_PASSWORD = "ise_api_password"
ISE_VERIFY_SSL = False  # set to True and install CA in production

# If you have multiple device types, you could expand this
SWITCH_USERNAME = "netops"
SWITCH_PASSWORD = "your_switch_password"
SWITCH_DEVICE_TYPE = "cisco_ios"  # netmiko device_type


# ---------- DATA MODELS ---------- #

@dataclass
class IseEndpointSession:
    mac: str
    ip: Optional[str]
    nas_ip: str
    nas_port: str
    profile: Optional[str]
    authz_result: Optional[str]


@dataclass
class SwitchInterfaceInfo:
    interface: str
    vlan: Optional[int]
    admin_up: bool
    oper_up: bool
    errors: Optional[str]
    run_config: str
    show_int: str
    mac_table_entry: str


@dataclass
class SviInfo:
    vlan: int
    svi_ip: Optional[str]
    svi_up: bool
    show_ip_int_brief: str


@dataclass
class EndpointSummary:
    ise_session: IseEndpointSession
    sw_if_info: Optional[SwitchInterfaceInfo]
    svi_info: Optional[SviInfo]
    ping_ok: Optional[bool]
    ping_output: Optional[str]


# ---------- ISE CLIENT (YOU MUST CUSTOMIZE) ---------- #

def query_ise_for_endpoint(last4: str) -> IseEndpointSession:
    """
    Query ISE for an endpoint whose MAC ends with the given last4.
    This is a skeleton: you MUST adapt the URL & parsing to your ISE version.

    Example approach:
      - Use ERS /ers/config/endpoint?filter=mac.EQ.00:11:22:33:44:55
      - Or use pxGrid to query live sessions by MAC

    For now, this function demonstrates the pattern and raises if not customized.
    """

    # --- Example pseudo-code using a placeholder endpoint ---
    # You MUST replace this with your actual ISE ERS/pxGrid queries.

    # Here we just raise to force you to wire in your environment.
    raise NotImplementedError(
        "query_ise_for_endpoint() needs to be implemented for your ISE API. "
        "Use last4 to find MAC in ISE sessions and return IseEndpointSession."
    )

    # Example shape once implemented:
    # mac = "00:11:22:33:A1:B2"
    # ip = "10.10.20.57"
    # nas_ip = "10.10.10.11"
    # nas_port = "GigabitEthernet1/0/12"
    # profile = "Corp_Laptop"
    # authz_result = "PermitAccess"
    #
    # return IseEndpointSession(
    #     mac=mac,
    #     ip=ip,
    #     nas_ip=nas_ip,
    #     nas_port=nas_port,
    #     profile=profile,
    #     authz_result=authz_result,
    # )


# ---------- SWITCH CLIENT ---------- #

def build_switch_params(host: str) -> dict:
    return {
        "device_type": SWITCH_DEVICE_TYPE,
        "host": host,
        "username": SWITCH_USERNAME,
        "password": SWITCH_PASSWORD,
        "fast_cli": True,
    }


def get_switch_interface_info(
    nas_ip: str, interface: str, mac: str
) -> SwitchInterfaceInfo:
    """
    SSH to the NAS switch and gather:
      - running-config for the interface
      - show interface
      - VLAN assignment
      - MAC table entry for the endpoint
    """
    params = build_switch_params(nas_ip)
    conn = ConnectHandler(**params)

    try:
        run_int = conn.send_command(f"show run interface {interface}", use_textfsm=False)
        show_int = conn.send_command(f"show interface {interface}", use_textfsm=False)

        # Try to extract VLAN from "switchport access vlan X"
        vlan = None
        for line in run_int.splitlines():
            line = line.strip().lower()
            if line.startswith("switchport access vlan"):
                try:
                    vlan = int(line.split()[-1])
                except ValueError:
                    pass

        # Admin/oper status from first line of "show interface"
        admin_up = "administratively down" not in show_int.lower()
        oper_up = "line protocol is up" in show_int.lower()

        # Simple error summary: count "input errors" and "output errors" lines
        errors_line = ""
        for line in show_int.splitlines():
            if "input errors" in line.lower() or "output errors" in line.lower():
                errors_line += line.strip() + "  "

        mac_table = conn.send_command(
            f"show mac address-table | include {mac[-4:]}",
            use_textfsm=False,
        )

        return SwitchInterfaceInfo(
            interface=interface,
            vlan=vlan,
            admin_up=admin_up,
            oper_up=oper_up,
            errors=errors_line.strip() or None,
            run_config=run_int,
            show_int=show_int,
            mac_table_entry=mac_table.strip(),
        )
    finally:
        conn.disconnect()


def get_svi_info(nas_ip: str, vlan: int) -> SviInfo:
    """
    On the NAS (or distro/core if you hop there later) check the SVI for the VLAN.
    For MVP, we just check the NAS; many access switches won't have the SVI,
    which is fine – you'll extend this later to walk uplinks.
    """
    params = build_switch_params(nas_ip)
    conn = ConnectHandler(**params)
    try:
        output = conn.send_command(
            f"show ip interface brief | include Vlan{vlan}",
            use_textfsm=False,
        )
        svi_ip = None
        svi_up = False

        for line in output.splitlines():
            parts = line.split()
            if parts and parts[0].lower().startswith(f"vlan{vlan}".lower()):
                if len(parts) >= 6:
                    svi_ip = parts[1]
                    status = parts[4].lower()
                    protocol = parts[5].lower()
                    svi_up = ("up" in status) and ("up" in protocol)
                break

        return SviInfo(
            vlan=vlan,
            svi_ip=svi_ip,
            svi_up=svi_up,
            show_ip_int_brief=output.strip(),
        )
    finally:
        conn.disconnect()


def ping_from_switch(host: str, target_ip: str) -> tuple[bool, str]:
    """
    SSH to a switch and run a simple ping.
    """
    params = build_switch_params(host)
    conn = ConnectHandler(**params)
    try:
        cmd = f"ping {target_ip}"
        output = conn.send_command(cmd, expect_string=r"#")
        success = "Success rate is" in output or "!" in output
        return success, output.strip()
    finally:
        conn.disconnect()


# ---------- SUMMARY / OUTPUT ---------- #

def summarize_endpoint(
    ise_session: IseEndpointSession,
    sw_if_info: Optional[SwitchInterfaceInfo],
    svi_info: Optional[SviInfo],
    ping_ok: Optional[bool],
    ping_output: Optional[str],
) -> str:
    lines: List[str] = []

    lines.append(f"Endpoint Tracker Report for MAC ending {ise_session.mac[-5:].replace(':','')}")
    lines.append("=" * 80)
    lines.append("")
    # ISE
    lines.append("[ISE Session]")
    lines.append(f"  MAC:           {ise_session.mac}")
    lines.append(f"  IP:            {ise_session.ip or 'N/A'}")
    lines.append(f"  NAS IP:        {ise_session.nas_ip}")
    lines.append(f"  NAS Port:      {ise_session.nas_port}")
    lines.append(f"  Profile:       {ise_session.profile or 'N/A'}")
    lines.append(f"  AuthZ Result:  {ise_session.authz_result or 'N/A'}")
    lines.append("")

    # Switch interface
    if sw_if_info:
        lines.append("[Access Switch Interface]")
        lines.append(f"  Interface:     {sw_if_info.interface}")
        lines.append(f"  VLAN:          {sw_if_info.vlan if sw_if_info.vlan is not None else 'Unknown'}")
        lines.append(f"  Admin Up:      {sw_if_info.admin_up}")
        lines.append(f"  Oper Up:       {sw_if_info.oper_up}")
        lines.append(f"  Errors:        {sw_if_info.errors or 'None detected (simple scan)'}")
        lines.append("")
        lines.append("  MAC Table Entry:")
        lines.append(f"    {sw_if_info.mac_table_entry or 'No matching MAC table entry found'}")
        lines.append("")
    else:
        lines.append("[Access Switch Interface]")
        lines.append("  No interface data collected.")
        lines.append("")

    # SVI
    if svi_info:
        lines.append("[SVI Info (on NAS switch)]")
        lines.append(f"  VLAN:          {svi_info.vlan}")
        lines.append(f"  SVI IP:        {svi_info.svi_ip or 'N/A'}")
        lines.append(f"  SVI Up:        {svi_info.svi_up}")
        lines.append("")
        lines.append("  show ip interface brief | include Vlan:")
        lines.append("    " + (svi_info.show_ip_int_brief or "no output"))
        lines.append("")
    else:
        lines.append("[SVI Info]")
        lines.append("  Not checked.")
        lines.append("")

    # Ping
    lines.append("[Ping Test]")
    if ise_session.ip:
        if ping_ok is None:
            lines.append("  Ping not attempted.")
        else:
            lines.append(f"  Ping {ise_session.ip}: {'SUCCESS' if ping_ok else 'FAILURE'}")
            if ping_output:
                for line in ping_output.splitlines():
                    lines.append(f"    {line}")
    else:
        lines.append("  No IP found in ISE session; ping not attempted.")
    lines.append("")

    return "\n".join(lines)


# ---------- CLI ---------- #

def main():
    parser = argparse.ArgumentParser(description="Track an endpoint by last 4 of MAC via ISE and Cisco switches.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--mac-last4", help="Last 4 hex digits of MAC (e.g. A1B2)")
    group.add_argument("--mac", help="Full MAC (e.g. 00:11:22:33:A1:B2)")

    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional path to save the report as a text file.",
    )

    args = parser.parse_args()

    # Resolve target MAC via ISE
    try:
        if args.mac:
            # You can overload query_ise_for_endpoint to accept full MAC if you like
            last4 = args.mac.replace(":", "").replace("-", "")[-4:]
        else:
            last4 = args.mac_last4

        ise_session = query_ise_for_endpoint(last4)
    except NotImplementedError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error querying ISE: {e}", file=sys.stderr)
        sys.exit(1)

    # Switch info
    sw_if_info = None
    svi_info = None
    ping_ok = None
    ping_output = None

    try:
        sw_if_info = get_switch_interface_info(
            nas_ip=ise_session.nas_ip,
            interface=ise_session.nas_port,
            mac=ise_session.mac,
        )
    except Exception as e:
        print(f"Warning: could not gather switch interface info: {e}", file=sys.stderr)

    # Only try SVI if we discovered a VLAN
    if sw_if_info and sw_if_info.vlan is not None:
        try:
            svi_info = get_svi_info(
                nas_ip=ise_session.nas_ip,
                vlan=sw_if_info.vlan,
            )
        except Exception as e:
            print(f"Warning: could not gather SVI info: {e}", file=sys.stderr)

    # Ping from the switch if we have an IP
    if ise_session.ip:
        try:
            ping_ok, ping_output = ping_from_switch(
                host=ise_session.nas_ip,
                target_ip=ise_session.ip,
            )
        except Exception as e:
            print(f"Warning: ping from switch failed: {e}", file=sys.stderr)

    report = summarize_endpoint(
        ise_session=ise_session,
        sw_if_info=sw_if_info,
        svi_info=svi_info,
        ping_ok=ping_ok,
        ping_output=ping_output,
    )

    print(report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"\nReport written to {args.output}")
        except Exception as e:
            print(f"Error writing report to file: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
