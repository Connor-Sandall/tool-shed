#!/usr/bin/env python3

import argparse
import json
import sys
from dataclasses import dataclass
from ipaddress import IPv4Network
from pathlib import Path
from typing import List, Optional, Tuple

# Try to support YAML if installed
try:
    import yaml  # type: ignore
except ImportError:
    yaml = None


# ---------- Data models ----------

@dataclass
class SubnetRequirement:
    name: str
    hosts: int
    needed_prefix: int


@dataclass
class AllocatedSubnet:
    name: str
    hosts_needed: int
    network: Optional[IPv4Network] = None  # None if parent unknown
    prefixlen: Optional[int] = None        # Always set in capacity-only mode

    @property
    def effective_prefixlen(self) -> int:
        if self.prefixlen is not None:
            return self.prefixlen
        if self.network is not None:
            return self.network.prefixlen
        raise ValueError("No prefix length information available")

    @property
    def capacity(self) -> int:
        p = self.effective_prefixlen
        total = 2 ** (32 - p)
        usable = max(0, total - 2)  # classic IPv4: network + broadcast
        return usable

    @property
    def waste(self) -> int:
        return self.capacity - self.hosts_needed


# ---------- Core helpers ----------

def hosts_to_prefix(hosts: int) -> int:
    """
    Return the smallest prefix length that can hold `hosts` usable addresses.
    Uses classic IPv4 subnetting (network + broadcast reserved).
    """
    if hosts <= 0:
        raise ValueError("hosts must be positive")

    for prefix in range(32, -1, -1):
        total = 2 ** (32 - prefix)
        usable = max(0, total - 2)
        if usable >= hosts:
            return prefix

    raise ValueError(f"Cannot find prefix large enough for {hosts} hosts")


def normalize_requirements_with_parent(raw, parent: IPv4Network) -> List[SubnetRequirement]:
    reqs: List[SubnetRequirement] = []
    for item in raw:
        name = item["name"]
        hosts = int(item["hosts"])
        needed_prefix = hosts_to_prefix(hosts)
        # If needed_prefix < parent.prefixlen, the requested subnet is larger than the parent block
        if needed_prefix < parent.prefixlen:
            raise ValueError(f"Requirement {name} ({hosts} hosts) cannot fit in parent {parent}")
        reqs.append(SubnetRequirement(name=name, hosts=hosts, needed_prefix=needed_prefix))
    # Sort by size: largest networks first (smallest prefix number)
    return sorted(reqs, key=lambda r: r.needed_prefix)


def normalize_requirements_no_parent(raw) -> List[SubnetRequirement]:
    reqs: List[SubnetRequirement] = []
    for item in raw:
        name = item["name"]
        hosts = int(item["hosts"])
        needed_prefix = hosts_to_prefix(hosts)
        reqs.append(SubnetRequirement(name=name, hosts=hosts, needed_prefix=needed_prefix))
    return sorted(reqs, key=lambda r: r.needed_prefix)


def split_until(block: IPv4Network, target_prefix: int) -> Tuple[IPv4Network, List[IPv4Network]]:
    """
    Given a block, split it into subnets of target_prefix and return:
      (allocated_subnet, remaining_subnets)
    """
    if block.prefixlen > target_prefix:
        raise ValueError("Block is smaller than target")
    if block.prefixlen == target_prefix:
        return block, []
    subs = list(block.subnets(new_prefix=target_prefix))
    allocated = subs[0]
    remaining = subs[1:]
    return allocated, remaining


def plan_subnets(parent: IPv4Network, requirements: List[SubnetRequirement]):
    """
    Mode A: concrete planning inside a known parent prefix.
    Returns (allocations, failed_requirements, remaining_free_blocks)
    """
    free_blocks: List[IPv4Network] = [parent]
    allocations: List[AllocatedSubnet] = []
    failed: List[SubnetRequirement] = []

    for req in requirements:
        # Always try to use the largest available blocks first
        free_blocks.sort(key=lambda n: n.prefixlen)  # smallest prefix number (largest block) first
        chosen_index = None
        for i, block in enumerate(free_blocks):
            if block.prefixlen <= req.needed_prefix:
                chosen_index = i
                break

        if chosen_index is None:
            failed.append(req)
            continue

        block = free_blocks.pop(chosen_index)

        if block.prefixlen == req.needed_prefix:
            allocated_block = block
            remaining: List[IPv4Network] = []
        else:
            allocated_block, remaining = split_until(block, req.needed_prefix)

        free_blocks.extend(remaining)
        allocations.append(
            AllocatedSubnet(
                name=req.name,
                hosts_needed=req.hosts,
                network=allocated_block,
                prefixlen=None,
            )
        )

    return allocations, failed, free_blocks


# ---------- I/O helpers ----------

def load_file(path_str: str):
    path = Path(path_str)
    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    text = path.read_text()

    if path.suffix.lower() in (".yaml", ".yml"):
        if yaml is None:
            raise RuntimeError("PyYAML is not installed, cannot parse YAML. Install with `pip install pyyaml`.")
        return yaml.safe_load(text)
    else:
        # Default to JSON
        return json.loads(text)


def to_json(
    parent: Optional[IPv4Network],
    allocations: List[AllocatedSubnet],
    failed,
    free_blocks: List[IPv4Network],
    suggested_parent_prefix: Optional[int] = None,
):
    data = {
        "parent_prefix": str(parent) if parent is not None else None,
        "allocations": [
            {
                "name": a.name,
                "hosts_needed": a.hosts_needed,
                "network": str(a.network) if a.network is not None else None,
                "prefixlen": a.effective_prefixlen,
                "capacity": a.capacity,
                "waste": a.waste,
            }
            for a in allocations
        ],
        "failed": [
            {"name": r.name, "hosts": r.hosts, "needed_prefix": r.needed_prefix}
            for r in failed
        ],
        "free_blocks": [str(b) for b in free_blocks],
        "suggested_parent_prefix": f"/{suggested_parent_prefix}" if suggested_parent_prefix is not None else None,
    }
    return json.dumps(data, indent=2)


def print_table(
    parent: Optional[IPv4Network],
    allocations: List[AllocatedSubnet],
    failed,
    free_blocks: List[IPv4Network],
    suggested_parent_prefix: Optional[int] = None,
):
    # Header
    if parent is not None:
        print(f"Parent prefix: {parent} (total usable hosts: {max(0, (2 ** (32 - parent.prefixlen)) - 2)})")
    else:
        print("Parent prefix: (not specified)")

    print()

    # Column setup
    headers = ["Name", "Network", "Prefix", "Hosts_needed", "Hosts_capacity", "Waste"]
    rows = []

    for a in allocations:
        network_str = str(a.network) if a.network is not None else ""
        prefix_str = f"/{a.effective_prefixlen}"
        rows.append([
            a.name,
            network_str,
            prefix_str,
            str(a.hosts_needed),
            str(a.capacity),
            str(a.waste),
        ])

    if rows:
        # Compute column widths
        col_widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                col_widths[i] = max(col_widths[i], len(cell))

        # Print header
        header_line = "  ".join(h.ljust(col_widths[i]) for i, h in enumerate(headers))
        print(header_line)
        print("  ".join("-" * col_widths[i] for i in range(len(headers))))

        # Print rows
        for row in rows:
            print("  ".join(row[i].ljust(col_widths[i]) for i in range(len(headers))))
    else:
        print("No allocations.")

    print()

    # Summary
    total_requested = sum(a.hosts_needed for a in allocations)
    total_capacity = sum(a.capacity for a in allocations)
    total_waste = total_capacity - total_requested

    print("Summary:")
    print(f"  Total requested hosts: {total_requested}")
    print(f"  Total planned capacity: {total_capacity}")
    print(f"  Total waste: {total_waste}")

    if parent is None and suggested_parent_prefix is not None:
        print(f"  Suggested single contiguous parent prefix size: /{suggested_parent_prefix}")
    print()

    # Failed
    if failed:
        print("Failed allocations:")
        for r in failed:
            print(f"  - {r.name}: {r.hosts} hosts (needs /{r.needed_prefix})")
        print()

    # Free space (only makes sense when parent is known)
    if parent is not None and free_blocks:
        print("Remaining free blocks (showing up to 10):")
        for block in free_blocks[:10]:
            print(f"  - {block}")
        if len(free_blocks) > 10:
            print(f"  ... ({len(free_blocks) - 10} more not shown)")
        print()


# ---------- CLI ----------

def main():
    parser = argparse.ArgumentParser(description="IP subnet capacity planner")
    parser.add_argument(
    "-f", "--file",
    default="requirements.json",
    help="Path to requirements file (YAML or JSON). Defaults to requirements.json",
    )

    parser.add_argument(
        "-p", "--parent-prefix",
        help="Optional parent prefix (e.g. 10.0.0.0/16). "
             "If omitted, tool runs in capacity-only mode.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output JSON instead of a human-readable table.",
    )

    args = parser.parse_args()

    try:
        data = load_file(args.file)
    except Exception as e:
        print(f"Error loading file: {e}", file=sys.stderr)
        sys.exit(1)

    # Figure out if we know the parent prefix (CLI overrides file)
    parent_prefix_str = args.parent_prefix or data.get("parent_prefix")
    parent: Optional[IPv4Network] = None
    allocations: List[AllocatedSubnet] = []
    failed = []
    free_blocks: List[IPv4Network] = []
    suggested_parent_prefix: Optional[int] = None

    requirements_raw = data.get("requirements")
    if not requirements_raw:
        print("Input file must contain a 'requirements' list.", file=sys.stderr)
        sys.exit(1)

    # Mode A: parent prefix known
    if parent_prefix_str:
        try:
            parent = IPv4Network(parent_prefix_str)
        except Exception as e:
            print(f"Invalid parent prefix '{parent_prefix_str}': {e}", file=sys.stderr)
            sys.exit(1)

        try:
            reqs = normalize_requirements_with_parent(requirements_raw, parent)
            allocations, failed, free_blocks = plan_subnets(parent, reqs)
        except Exception as e:
            print(f"Error during planning: {e}", file=sys.stderr)
            sys.exit(1)

    # Mode B: capacity-only planning
    else:
        try:
            reqs = normalize_requirements_no_parent(requirements_raw)
        except Exception as e:
            print(f"Error in requirements: {e}", file=sys.stderr)
            sys.exit(1)

        allocations = [
            AllocatedSubnet(
                name=r.name,
                hosts_needed=r.hosts,
                network=None,
                prefixlen=r.needed_prefix,
            )
            for r in reqs
        ]
        failed = []
        free_blocks = []
        total_hosts = sum(r.hosts for r in reqs)
        suggested_parent_prefix = hosts_to_prefix(total_hosts)

    # Output
    if args.json:
        print(
            to_json(
                parent=parent,
                allocations=allocations,
                failed=failed,
                free_blocks=free_blocks,
                suggested_parent_prefix=suggested_parent_prefix,
            )
        )
    else:
        print_table(
            parent=parent,
            allocations=allocations,
            failed=failed,
            free_blocks=free_blocks,
            suggested_parent_prefix=suggested_parent_prefix,
        )

    # Non-zero exit code if some requirements could not be satisfied (in parent-known mode)
    if failed and parent is not None:
        sys.exit(1)


if __name__ == "__main__":
    main()
