#!/usr/bin/env python3

import re
import argparse
from dataclasses import dataclass, field
from typing import List, Dict, Optional


# ---------------- Data Models ---------------- #

@dataclass
class AceEntry:
    seq: Optional[int]
    action: str        # 'permit' or 'deny'
    text: str          # normalized ACE text (no match counters)
    matches: int       # "(123 matches)" parsed from show access-lists
    has_log: bool      # whether 'log' appears on this ACE
    is_any_any: bool   # whether this ACE effectively matches any-any
    raw_line: str      # original ACE line (trimmed)


@dataclass
class Acl:
    name: str
    type: str          # 'standard', 'extended', or 'unknown'
    entries: List[AceEntry] = field(default_factory=list)


# ---------------- Parsing Functions ---------------- #

def parse_show_acls(text: str) -> Dict[str, Acl]:
    """
    Parse 'show access-lists' output into Acl objects keyed by ACL name/number.
    Expects Cisco-style output like:
      Standard IP access list 1
        10 permit 192.168.1.0 0.0.0.255 (123 matches)
      Extended IP access list WEB-FILTER
        10 permit tcp any any eq 80 (1234 matches)
    """
    acls: Dict[str, Acl] = {}
    current_acl: Optional[Acl] = None

    for raw in text.splitlines():
        line = raw.rstrip("\n")
        stripped = line.strip()
        if not stripped:
            continue

        # ACL header line
        m = re.match(r'^(Standard|Extended)\s+IP access list\s+(.+)$',
                     stripped, re.IGNORECASE)
        if m:
            acl_type = m.group(1).lower()
            name = m.group(2).strip()
            current_acl = Acl(name=name, type=acl_type)
            acls[name] = current_acl
            continue

        # ACE lines under the current ACL
        if current_acl:
            tokens = stripped.split()
            seq: Optional[int] = None
            action: Optional[str] = None

            # Format: "<seq> permit/deny ..."
            if tokens[0].isdigit() and len(tokens) > 1 and tokens[1].lower() in ("permit", "deny"):
                seq = int(tokens[0])
                action = tokens[1].lower()
                ace_rest = " ".join(tokens[2:])
            # Format: "permit/deny ..."
            elif tokens[0].lower() in ("permit", "deny"):
                action = tokens[0].lower()
                ace_rest = " ".join(tokens[1:])
            else:
                continue

            # Match counter: "(123 matches)"
            match_count = 0
            mm = re.search(r"\((\d+)\s+matches\)", stripped)
            if mm:
                try:
                    match_count = int(mm.group(1))
                except ValueError:
                    match_count = 0

            # Normalize text by stripping match counter
            text_no_matches = re.sub(r"\(\d+\s+matches\)", "", stripped).strip()

            lower = stripped.lower()
            has_log = " log" in lower
            is_any_any = " any any" in lower or " ip any any" in lower

            ace = AceEntry(
                seq=seq,
                action=action,
                text=text_no_matches,
                matches=match_count,
                has_log=has_log,
                is_any_any=is_any_any,
                raw_line=stripped,
            )
            current_acl.entries.append(ace)

    return acls


def find_acl_references(running_config: str, acl_names: List[str]) -> Dict[str, List[str]]:
    """
    Look through running-config text to see where each ACL name is referenced.
    Any line containing the ACL name, excluding ACL definition lines, is counted.
    """
    refs: Dict[str, List[str]] = {name: [] for name in acl_names}
    lines = running_config.splitlines()

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue

        # Skip ACL definition lines themselves
        if (re.search(r"\baccess-list\b", stripped, re.IGNORECASE) or
                re.search(r"\bip access-list\b", stripped, re.IGNORECASE)):
            continue

        for name in acl_names:
            if re.search(rf"\b{re.escape(name)}\b", stripped):
                refs[name].append(stripped)

    return refs


# ---------------- Analysis ---------------- #

def analyze_acls(
    acls: Dict[str, Acl],
    refs: Dict[str, List[str]],
    running_config_provided: bool = True
) -> str:

    """
    Generate a text report of:
      - per-ACL stats
      - redundancies / shadowed rules
      - missing deny / missing logging
      - permit any any
      - unused ACLs
      - high-volume ACLs
    """
    report_lines: List[str] = []

    report_lines.append("ACL Checker Report")
    report_lines.append("=" * 80)
    report_lines.append("")
    total_acls = len(acls)
    report_lines.append(f"Total ACLs parsed: {total_acls}")
    report_lines.append("")

    # Global tracking
    acl_total_matches: Dict[str, int] = {}
    acls_with_permit_any_any: List[str] = []
    acls_missing_deny: List[str] = []
    acls_deny_no_log: List[str] = []
    acls_unused: List[str] = []

    for name, acl in acls.items():
        entries = acl.entries
        total_matches = sum(e.matches for e in entries)
        acl_total_matches[name] = total_matches

        has_deny = any(e.action == "deny" for e in entries)
        has_deny_with_log = any(e.action == "deny" and e.has_log for e in entries)
        has_permit_any_any = any(e.action == "permit" and e.is_any_any for e in entries)

        if has_permit_any_any:
            acls_with_permit_any_any.append(name)
        if not has_deny:
            acls_missing_deny.append(name)
        if has_deny and not has_deny_with_log:
            acls_deny_no_log.append(name)
        if not refs.get(name):
            acls_unused.append(name)

        # Redundancy detection:
        #   - duplicate entries
        #   - entries after a 'permit/deny ... any any' are shadowed (simplified)
        seen_normalized: Dict[str, int] = {}
        redundant_entries: List[AceEntry] = []
        shadow_mode = False

        for idx, e in enumerate(entries):
            norm = e.text.lower()

            # duplicate
            if norm in seen_normalized:
                redundant_entries.append(e)
            else:
                seen_normalized[norm] = idx

            # shadowing after any-any (simplified model)
            if not shadow_mode and e.is_any_any:
                shadow_mode = True
                continue
            if shadow_mode:
                redundant_entries.append(e)

        # Per-ACL section
        report_lines.append(f"ACL: {name} (type: {acl.type})")
        report_lines.append("-" * 80)
        report_lines.append(f"  Total ACEs: {len(entries)}")
        report_lines.append(f"  Total matches: {total_matches}")

        used_refs = refs.get(name, [])

        if running_config_provided:
            if used_refs:
                report_lines.append(f"  Referenced in running-config: YES ({len(used_refs)} lines)")
            else:
                report_lines.append("  Referenced in running-config: NO (candidate for cleanup)")
        else:
            report_lines.append("  Referenced in running-config: N/A (no running-config provided)")


        report_lines.append(f"  Has any deny lines: {'YES' if has_deny else 'NO'}")
        report_lines.append(f"  Has deny with log: {'YES' if has_deny_with_log else 'NO'}")
        report_lines.append(f"  Contains permit any any: {'YES' if has_permit_any_any else 'NO'}")

        # Warnings / insights
        warnings: List[str] = []

        if has_permit_any_any:
            warnings.append("Contains 'permit any any' which may be overly permissive.")
        if not has_deny:
            warnings.append("No explicit deny line; relies on implicit deny.")
        if has_deny and not has_deny_with_log:
            warnings.append("Deny lines present but none with 'log'; consider adding logging.")
        if not used_refs:
            warnings.append("ACL appears unused in running-config; candidate for deletion (verify first).")
        if total_matches > 10000:
            warnings.append("High total match count; this ACL is heavily used and changes may be high impact.")

        if warnings:
            report_lines.append("  Warnings:")
            for w in warnings:
                report_lines.append(f"    - {w}")

        if redundant_entries:
            report_lines.append("  Redundant / shadowed entries detected:")
            for e in redundant_entries:
                report_lines.append(f"    - {e.raw_line}")

        if used_refs:
            report_lines.append("  Sample references:")
            for ref_line in used_refs[:5]:
                report_lines.append(f"    - {ref_line}")

        report_lines.append("")

    # --------------- Global Summary --------------- #

    report_lines.append("=" * 80)
    report_lines.append("Global Insights")
    report_lines.append("=" * 80)
    report_lines.append("")

    if acls_with_permit_any_any:
        report_lines.append("ACLs containing 'permit any any':")
        report_lines.append("  " + ", ".join(acls_with_permit_any_any))

    if acls_missing_deny:
        report_lines.append("")
        report_lines.append("ACLs missing explicit deny lines:")
        report_lines.append("  " + ", ".join(acls_missing_deny))

    if acls_deny_no_log:
        report_lines.append("")
        report_lines.append("ACLs with deny lines but none using 'log':")
        report_lines.append("  " + ", ".join(acls_deny_no_log))

    if acls_unused:
        report_lines.append("")
        report_lines.append("ACLs not referenced in running-config (cleanup candidates):")
        report_lines.append("  " + ", ".join(acls_unused))

    # High volume ACLs
    if acl_total_matches:
        report_lines.append("")
        report_lines.append("Top ACLs by total matches:")
        sorted_high = sorted(acl_total_matches.items(), key=lambda kv: kv[1], reverse=True)
        for name, count in sorted_high[:5]:
            report_lines.append(f"  - {name}: {count} matches")

    report_lines.append("")
    return "\n".join(report_lines)


# ---------------- CLI Entry ---------------- #

def main():
    parser = argparse.ArgumentParser(description="Comprehensive ACL checker")

    parser.add_argument(
        "-r", "--running-config",
        help="Path to running-config text file (optional)",
    )
    parser.add_argument(
        "-a", "--show-acl",
        help="Path to 'show access-lists' text file (optional)",
    )
    parser.add_argument(
        "-o", "--output",
        default="acl_checker_report.txt",
        help="Output report file path (default: acl_checker_report.txt)",
    )

    args = parser.parse_args()

    # Require at least one input
    if not args.running_config and not args.show_acl:
        raise SystemExit(
            "Error: you must provide at least one input file:\n"
            "  -r running-config.txt\n"
            "  -a show-access-lists.txt\n"
        )

    running_config_text = ""
    show_acl_text = ""

    # Load running-config if provided
    if args.running_config:
        try:
            with open(args.running_config, "r", encoding="utf-8", errors="ignore") as f:
                running_config_text = f.read()
        except Exception as e:
            raise SystemExit(f"Error reading running-config file: {e}")

    # Load show access-lists if provided
    if args.show_acl:
            try:
                with open(args.show_acl, "r", encoding="utf-8", errors="ignore") as f:
                    show_acl_text = f.read()
            except Exception as e:
                raise SystemExit(f"Error reading show access-lists file: {e}")

    # ---------- Behavior Modes ----------

    # Mode 1: show access-lists only
    if args.show_acl and not args.running_config:
        acls = parse_show_acls(show_acl_text)
        if not acls:
            raise SystemExit("No ACLs parsed from show access-lists file.")

        # No reference data available
        refs = {name: [] for name in acls.keys()}

        report = analyze_acls(acls, refs, running_config_provided=False)


    # Mode 2: running-config only
    elif args.running_config and not args.show_acl:
        # We can't parse ACE counters, but we can:
        # - extract ACL names
        # - detect unused / referenced ACLs
        acl_names = []

        for line in running_config_text.splitlines():
            m = re.search(r"\bip access-group\s+(\S+)", line, re.IGNORECASE)
            if m:
                acl_names.append(m.group(1))

        acl_names = sorted(set(acl_names))

        if not acl_names:
            raise SystemExit(
                "No ACL references detected in running-config.\n"
                "Provide -a show-access-lists.txt for deeper analysis."
            )

        refs = find_acl_references(running_config_text, acl_names)

        # Build placeholder ACL structures
        acls = {
            name: Acl(name=name, type="unknown", entries=[])
            for name in acl_names
        }

        report = analyze_acls(acls, refs)

    # Mode 3: full-analysis mode (best case)
    else:
        acls = parse_show_acls(show_acl_text)
        if not acls:
            raise SystemExit("No ACLs parsed from show access-lists file.")

        refs = find_acl_references(running_config_text, list(acls.keys()))
        report = analyze_acls(acls, refs)

    # ---------- Write report ----------

    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
    except Exception as e:
        raise SystemExit(f"Error writing output report file: {e}")

    print(f"ACL analysis complete. Report written to {args.output}")



if __name__ == "__main__":
    main()
