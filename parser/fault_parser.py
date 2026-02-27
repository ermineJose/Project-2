#!/usr/bin/env python3
"""
fault_parser.py - Stage-2 Translation Fault Log Parser

Reads KVM/QEMU logs and explains each virtualization event in
human-readable terms. Designed as an educational tool to understand
how Stage-1 vs Stage-2 translation works.

Input sources:
  - QEMU debug log (-D output)
  - Host dmesg (KVM messages)
  - ftrace KVM trace events
  - KVM stats from debugfs

Usage:
  python3 fault_parser.py                    # Auto-detect logs in ../logs/
  python3 fault_parser.py --log FILE         # Parse a specific log file
  python3 fault_parser.py --all              # Parse all logs and summarize
"""

import argparse
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


# ============================================================
# Knowledge Base: What each fault/exit reason means
# ============================================================

class TranslationStage(Enum):
    STAGE1 = "Stage-1 (Guest OS page table: VA → GPA)"
    STAGE2 = "Stage-2 (Hypervisor page table: GPA → HPA)"
    UNKNOWN = "Unknown stage"


@dataclass
class FaultEvent:
    """A parsed fault/exit event with explanation."""
    timestamp: str = ""
    event_type: str = ""
    raw_line: str = ""
    address: Optional[int] = None
    exit_reason: str = ""
    stage: TranslationStage = TranslationStage.UNKNOWN
    explanation: str = ""
    details: dict = field(default_factory=dict)


# x86 KVM Exit Reasons (from Intel SDM Vol. 3C, Appendix C)
X86_EXIT_REASONS = {
    0:  ("EXCEPTION_NMI",
         "Guest triggered an exception or NMI.",
         "Stage-1 (guest internal fault like page fault or #GP)"),
    1:  ("EXTERNAL_INTERRUPT",
         "External interrupt arrived while guest was running.",
         "Not a translation fault - hardware interrupt from host device."),
    2:  ("TRIPLE_FAULT",
         "Guest triple-faulted (fault handler itself faulted).",
         "Catastrophic guest failure - all exception handling failed."),
    7:  ("INTERRUPT_WINDOW",
         "KVM needs to inject an interrupt into the guest.",
         "Not a fault - KVM scheduling."),
    10: ("CPUID",
         "Guest executed CPUID instruction.",
         "Not a fault - KVM emulates CPUID to hide/modify CPU features."),
    12: ("HLT",
         "Guest executed HLT (halt until interrupt).",
         "Not a fault - guest CPU is idle, KVM yields the host CPU."),
    18: ("VMCALL",
         "Guest issued a hypercall to the hypervisor.",
         "Not a fault - intentional guest→hypervisor communication."),
    28: ("CR_ACCESS",
         "Guest accessed a control register (CR0, CR3, CR4).",
         "KVM intercepts CR writes to maintain shadow page tables."),
    30: ("IO_INSTRUCTION",
         "Guest performed port I/O (IN/OUT instruction).",
         "Not a translation fault - I/O device emulation by QEMU."),
    31: ("MSR_READ",
         "Guest read a Model-Specific Register.",
         "KVM intercepts certain MSR reads to emulate them."),
    32: ("MSR_WRITE",
         "Guest wrote a Model-Specific Register.",
         "KVM intercepts certain MSR writes to emulate them."),
    48: ("EPT_VIOLATION",
         "Extended Page Table (Stage-2) violation! The guest accessed a "
         "Guest Physical Address (GPA) that the EPT doesn't allow.",
         ">>> STAGE-2 FAULT! The hypervisor's EPT had no mapping for this GPA, "
         "or the access type (R/W/X) was not permitted. KVM must decide: "
         "is this MMIO? Is it a lazy mapping? Should the guest be killed?"),
    49: ("EPT_MISCONFIG",
         "EPT entry has an invalid/reserved configuration.",
         ">>> STAGE-2 FAULT! The EPT entry itself is malformed. This usually "
         "means a KVM bug or intentional MMIO marker."),
    52: ("PREEMPTION_TIMER",
         "VMX preemption timer expired.",
         "Not a fault - scheduler timer for fair CPU sharing."),
}

# ARM Exception Classes (ESR_ELx.EC field)
ARM_EXCEPTION_CLASSES = {
    0x00: ("UNKNOWN", "Unknown exception", TranslationStage.UNKNOWN),
    0x01: ("WFI_WFE", "WFI/WFE instruction trap", TranslationStage.UNKNOWN),
    0x15: ("SVC_HVC_SMC", "HVC/SMC instruction (hypercall)", TranslationStage.UNKNOWN),
    0x18: ("MSR_MRS_TRAP", "MSR/MRS access trap", TranslationStage.UNKNOWN),
    0x20: ("IABT_LOW", "Instruction Abort from lower EL (Stage-1 fault in guest)",
           TranslationStage.STAGE1),
    0x21: ("IABT_CUR", "Instruction Abort from current EL", TranslationStage.STAGE1),
    0x24: ("DABT_LOW", "Data Abort from lower EL (Stage-1 or Stage-2 fault)",
           TranslationStage.STAGE2),
    0x25: ("DABT_CUR", "Data Abort from current EL", TranslationStage.STAGE1),
}

# ARM Data/Instruction Fault Status Codes (DFSC/IFSC in ESR)
ARM_FAULT_STATUS = {
    0b000000: "Address size fault, level 0",
    0b000001: "Address size fault, level 1",
    0b000010: "Address size fault, level 2",
    0b000011: "Address size fault, level 3",
    0b000100: "Translation fault, level 0",
    0b000101: "Translation fault, level 1 (Stage-2 L1 page table miss!)",
    0b000110: "Translation fault, level 2 (Stage-2 L2 page table miss!)",
    0b000111: "Translation fault, level 3 (Stage-2 L3 page table miss!)",
    0b001001: "Access flag fault, level 1",
    0b001010: "Access flag fault, level 2",
    0b001011: "Access flag fault, level 3",
    0b001101: "Permission fault, level 1 (Stage-2 blocked this access!)",
    0b001110: "Permission fault, level 2 (Stage-2 blocked this access!)",
    0b001111: "Permission fault, level 3 (Stage-2 blocked this access!)",
    0b010000: "Synchronous external abort",
    0b110000: "TLB conflict abort",
}

# QEMU memory regions for reference
QEMU_X86_MEMORY_MAP = {
    (0x00000000, 0x000FFFFF): "Legacy region (real-mode IVT, BIOS data, VGA)",
    (0x00100000, 0x0FFFFFFF): "Guest RAM (low, up to ~256MB)",
    (0xB0000000, 0xBFFFFFFF): "PCI ECAM (Express Config Space)",
    (0xC0000000, 0xDFFFFFFF): "PCI MMIO (32-bit BAR region)",
    (0xFEC00000, 0xFEC00FFF): "I/O APIC MMIO",
    (0xFED00000, 0xFED003FF): "HPET MMIO",
    (0xFEE00000, 0xFEE00FFF): "Local APIC MMIO",
    (0xFFFC0000, 0xFFFFFFFF): "Firmware/BIOS ROM",
}

QEMU_ARM_MEMORY_MAP = {
    (0x00000000, 0x03FFFFFF): "Flash memory",
    (0x08000000, 0x0800FFFF): "GIC Distributor",
    (0x08010000, 0x0801FFFF): "GIC CPU Interface",
    (0x09000000, 0x09000FFF): "UART (PL011)",
    (0x09010000, 0x09010FFF): "RTC (PL031)",
    (0x0A000000, 0x0A000FFF): "Virtio MMIO #0",
    (0x10000000, 0x3EFFFFFF): "PCI MMIO",
    (0x3F000000, 0x3FFFFFFF): "PCI ECAM",
    (0x40000000, 0xFFFFFFFF): "RAM",
}


def identify_memory_region(addr: int, arch: str = "x86") -> str:
    """Given a GPA, identify what memory region it belongs to."""
    mem_map = QEMU_X86_MEMORY_MAP if arch == "x86" else QEMU_ARM_MEMORY_MAP
    for (start, end), name in mem_map.items():
        if start <= addr <= end:
            return name
    return "Unknown/unmapped region"


# ============================================================
# Log Parsers
# ============================================================

class QEMULogParser:
    """Parse QEMU debug log (-D output)."""

    # Patterns for QEMU log entries
    PATTERNS = {
        'guest_error': re.compile(
            r'guest error:?\s*(.*)', re.IGNORECASE
        ),
        'unimplemented': re.compile(
            r'unimplemented\s*(.*)', re.IGNORECASE
        ),
        'vmport': re.compile(
            r'vmport:.*unknown command\s+(\w+)', re.IGNORECASE
        ),
        'mmio_read': re.compile(
            r'(?:kvm_)?mmio[_\s]+read\s+.*?(?:addr|address|@)\s*(?:=\s*)?0x([0-9a-fA-F]+)'
            r'.*?(?:len|size|sz)\s*(?:=\s*)?(\d+)'
            r'(?:.*?(?:val|data|value)\s*(?:=\s*)?0x([0-9a-fA-F]+))?',
            re.IGNORECASE
        ),
        'mmio_write': re.compile(
            r'(?:kvm_)?mmio[_\s]+write\s+.*?(?:addr|address|@)\s*(?:=\s*)?0x([0-9a-fA-F]+)'
            r'.*?(?:val|data|value)\s*(?:=\s*)?0x([0-9a-fA-F]+)',
            re.IGNORECASE
        ),
        'ept_violation': re.compile(
            r'EPT violation.*?(?:GPA|addr(?:ess)?)\s*(?:=\s*)?0x([0-9a-fA-F]+)',
            re.IGNORECASE
        ),
        'kvm_exit': re.compile(
            r'kvm[_\s]+exit\s*:?\s*(?:reason\s*(?:=\s*)?)?(\d+)',
            re.IGNORECASE
        ),
        'kvm_page_fault': re.compile(
            r'kvm[_\s]+page[_\s]+fault\s*:?\s*(?:addr(?:ess)?\s*(?:=\s*)?)?0x([0-9a-fA-F]+)',
            re.IGNORECASE
        ),
    }

    def parse_file(self, filepath: str) -> list[FaultEvent]:
        events = []
        try:
            with open(filepath) as f:
                for line_num, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    event = self._parse_line(line, line_num)
                    if event:
                        events.append(event)
        except FileNotFoundError:
            print(f"  [!] File not found: {filepath}")
        except PermissionError:
            print(f"  [!] Permission denied: {filepath}")
        return events

    def _parse_line(self, line: str, line_num: int) -> Optional[FaultEvent]:
        # Try each pattern
        for name, pattern in self.PATTERNS.items():
            match = pattern.search(line)
            if not match:
                continue

            event = FaultEvent(
                timestamp=f"line {line_num}",
                raw_line=line,
                event_type=name,
            )

            if name == 'mmio_read':
                addr = int(match.group(1), 16)
                size = int(match.group(2))
                val = int(match.group(3), 16) if match.group(3) else None
                region = identify_memory_region(addr)
                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = "MMIO Read"
                event.explanation = (
                    f"Guest read {size} bytes from GPA 0x{addr:X} ({region}).\n"
                    f"    HOW IT WORKS:\n"
                    f"      1. Guest executed a memory read instruction\n"
                    f"      2. Stage-1 translation: VA → GPA 0x{addr:X} (success)\n"
                    f"      3. Stage-2 translation: GPA 0x{addr:X} → FAULT!\n"
                    f"         (This GPA is marked as MMIO in EPT/Stage-2 tables)\n"
                    f"      4. CPU exits to hypervisor (VMEXIT / trap to EL2)\n"
                    f"      5. KVM sees it's MMIO, forwards to QEMU\n"
                    f"      6. QEMU emulates the device read"
                )
                if val is not None:
                    event.explanation += f", returns 0x{val:X}"
                event.explanation += (
                    f"\n      7. KVM injects the value back into the guest\n"
                    f"      8. Guest continues, unaware anything special happened"
                )
                event.details = {'addr': addr, 'size': size, 'value': val, 'region': region}

            elif name == 'mmio_write':
                addr = int(match.group(1), 16)
                val = int(match.group(2), 16)
                region = identify_memory_region(addr)
                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = "MMIO Write"
                event.explanation = (
                    f"Guest wrote 0x{val:X} to GPA 0x{addr:X} ({region}).\n"
                    f"    Same process as MMIO read, but QEMU emulates a device write.\n"
                    f"    The hypervisor intercepts this via Stage-2 fault."
                )
                event.details = {'addr': addr, 'value': val, 'region': region}

            elif name == 'ept_violation':
                addr = int(match.group(1), 16)
                region = identify_memory_region(addr)
                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = "EPT Violation"
                event.explanation = (
                    f">>> STAGE-2 FAULT at GPA 0x{addr:X} ({region})!\n"
                    f"    The guest tried to access this address, but the EPT\n"
                    f"    (Extended Page Table = Intel's Stage-2) had no valid mapping.\n"
                    f"    \n"
                    f"    POSSIBLE CAUSES:\n"
                    f"    - MMIO access (device register, not RAM)\n"
                    f"    - Guest accessing memory beyond its allocated RAM\n"
                    f"    - Lazy page mapping (KVM maps pages on demand)\n"
                    f"    - Guest trying to execute from non-executable page"
                )
                event.details = {'addr': addr, 'region': region}

            elif name == 'kvm_exit':
                reason_num = int(match.group(1))
                if reason_num in X86_EXIT_REASONS:
                    name_str, desc, detail = X86_EXIT_REASONS[reason_num]
                    event.exit_reason = f"KVM Exit #{reason_num}: {name_str}"
                    event.stage = (TranslationStage.STAGE2
                                   if reason_num in (48, 49)
                                   else TranslationStage.STAGE1
                                   if reason_num == 0
                                   else TranslationStage.UNKNOWN)
                    event.explanation = f"{desc}\n    {detail}"
                else:
                    event.exit_reason = f"KVM Exit #{reason_num}"
                    event.explanation = f"Exit reason {reason_num} (see Intel SDM Appendix C)"
                event.details = {'reason': reason_num}

            elif name == 'kvm_page_fault':
                addr = int(match.group(1), 16)
                region = identify_memory_region(addr)
                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = "KVM Page Fault"
                event.explanation = (
                    f"KVM handled a page fault at GPA 0x{addr:X} ({region}).\n"
                    f"    This means the Stage-2 (EPT) didn't have a mapping and\n"
                    f"    KVM is now creating one (lazy allocation)."
                )

            elif name == 'guest_error':
                event.exit_reason = "Guest Error"
                event.explanation = (
                    f"QEMU detected an error from the guest: {match.group(1)}\n"
                    f"    This might be the guest accessing a non-existent device\n"
                    f"    or triggering an unhandled condition."
                )

            elif name == 'unimplemented':
                event.exit_reason = "Unimplemented Feature"
                event.explanation = (
                    f"Guest used a feature QEMU doesn't emulate: {match.group(1)}\n"
                    f"    QEMU logged this because the guest accessed something\n"
                    f"    that isn't fully implemented in the virtual hardware."
                )

            elif name == 'vmport':
                cmd = match.group(1)
                event.exit_reason = "VMPort Access"
                event.stage = TranslationStage.STAGE2
                event.explanation = (
                    f"Guest accessed VMware-style backdoor port (command 0x{cmd}).\n"
                    f"    The guest executed an I/O instruction to the VMware backdoor port.\n"
                    f"    KVM intercepted the I/O → VMEXIT → QEMU tried to emulate\n"
                    f"    but the command is unknown. This is a Stage-2 I/O intercept."
                )

            return event

        return None


class FtraceParser:
    """Parse Linux ftrace KVM events."""

    # ftrace line format:
    #   <process>-<pid> [cpu] timestamp: <event>: <data>
    FTRACE_LINE = re.compile(
        r'^\s*(.+?)-(\d+)\s+\[(\d+)\]\s+[\d.]+:\s+(\w+):\s+(.*)'
    )

    KVM_EXIT_PATTERN = re.compile(
        r'reason\s+(\w+)(?:\s+rip\s+0x([0-9a-f]+))?'
        r'(?:\s+info1\s+0x([0-9a-f]+))?'
        r'(?:\s+info2\s+0x([0-9a-f]+))?',
        re.IGNORECASE
    )

    KVM_MMIO_PATTERN = re.compile(
        r'mmio\s+(\w+)\s+len\s+(\d+)\s+gpa\s+0x([0-9a-f]+)\s+val\s+0x([0-9a-f]+)',
        re.IGNORECASE
    )

    def parse_file(self, filepath: str) -> list[FaultEvent]:
        events = []
        try:
            with open(filepath) as f:
                for line in f:
                    line = line.strip()
                    match = self.FTRACE_LINE.match(line)
                    if not match:
                        continue

                    process = match.group(1)
                    pid = match.group(2)
                    cpu = match.group(3)
                    event_name = match.group(4)
                    data = match.group(5)

                    event = self._parse_event(event_name, data, line)
                    if event:
                        event.timestamp = f"pid={pid} cpu={cpu}"
                        events.append(event)
        except FileNotFoundError:
            print(f"  [!] File not found: {filepath}")
        except PermissionError:
            print(f"  [!] Permission denied: {filepath}")
        return events

    def _parse_event(self, event_name: str, data: str, raw: str) -> Optional[FaultEvent]:
        event = FaultEvent(raw_line=raw, event_type=event_name)

        if event_name == 'kvm_exit':
            match = self.KVM_EXIT_PATTERN.search(data)
            if match:
                reason_str = match.group(1)
                # Try to look up the reason
                try:
                    reason_num = int(reason_str)
                except ValueError:
                    # It's a string name like "EPT_VIOLATION"
                    reason_num = None
                    for num, (name, _, _) in X86_EXIT_REASONS.items():
                        if name == reason_str.upper():
                            reason_num = num
                            break

                if reason_num is not None and reason_num in X86_EXIT_REASONS:
                    name_str, desc, detail = X86_EXIT_REASONS[reason_num]
                    event.exit_reason = f"VMEXIT: {name_str}"
                    event.stage = (TranslationStage.STAGE2
                                   if reason_num in (48, 49)
                                   else TranslationStage.UNKNOWN)
                    event.explanation = f"{desc}\n    {detail}"
                else:
                    event.exit_reason = f"VMEXIT: {reason_str}"
                    event.explanation = f"KVM exit reason: {reason_str}"

                # info2 for EPT violations is the GPA
                if match.group(4):
                    addr = int(match.group(4), 16)
                    event.address = addr
                    region = identify_memory_region(addr)
                    event.explanation += f"\n    Faulting GPA: 0x{addr:X} ({region})"

                return event

        elif event_name == 'kvm_mmio':
            match = self.KVM_MMIO_PATTERN.search(data)
            if match:
                direction = match.group(1)  # read/write
                size = int(match.group(2))
                addr = int(match.group(3), 16)
                val = int(match.group(4), 16)
                region = identify_memory_region(addr)

                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = f"MMIO {direction.upper()}"
                event.explanation = (
                    f"Stage-2 intercepted MMIO {direction}: "
                    f"{size}B at GPA 0x{addr:X} ({region}), val=0x{val:X}"
                )
                return event

        elif event_name == 'kvm_page_fault':
            # Try to extract address
            addr_match = re.search(r'0x([0-9a-f]+)', data)
            if addr_match:
                addr = int(addr_match.group(1), 16)
                region = identify_memory_region(addr)
                event.address = addr
                event.stage = TranslationStage.STAGE2
                event.exit_reason = "KVM Page Fault (Stage-2)"
                event.explanation = (
                    f"Stage-2 page fault at GPA 0x{addr:X} ({region}).\n"
                    f"    KVM is creating/updating the EPT mapping for this address."
                )
                return event

        elif event_name in ('kvm_entry',):
            # Skip entry events (too noisy)
            return None

        return None


class DmesgParser:
    """Parse host dmesg for KVM-related messages."""

    KVM_PATTERNS = {
        'kvm_init': re.compile(r'kvm.*?:.*?(?:vmx|svm|loaded)', re.IGNORECASE),
        'kvm_error': re.compile(r'kvm.*?(?:error|bug|warning|fail)', re.IGNORECASE),
        'ept': re.compile(r'(?:ept|npt).*?(?:fault|violation|error)', re.IGNORECASE),
    }

    def parse_file(self, filepath: str) -> list[FaultEvent]:
        events = []
        try:
            with open(filepath) as f:
                for line in f:
                    line = line.strip()
                    for name, pattern in self.KVM_PATTERNS.items():
                        if pattern.search(line):
                            event = FaultEvent(
                                raw_line=line,
                                event_type=name,
                                exit_reason=f"dmesg: {name}",
                                explanation=f"Host kernel message: {line}",
                            )
                            events.append(event)
                            break
        except (FileNotFoundError, PermissionError) as e:
            print(f"  [!] Cannot read {filepath}: {e}")
        return events


class GuestConsoleParser:
    """Parse the guest console output from fault_trigger_user."""

    # Patterns matching our fault_trigger_user.c output
    PATTERNS = {
        'test_header': re.compile(
            r'===\s*Test\s+(\d+):\s*(.*?)\s*==='
        ),
        'probe_result_ok': re.compile(
            r'Probing GPA (0x[0-9a-fA-F]+)\s*\((.*?)\).*?\n.*?Read OK:\s*(0x[0-9a-fA-F]+)',
            re.DOTALL
        ),
        'probe_line': re.compile(
            r'Probing GPA (0x[0-9a-fA-F]+)\s*\((.*?)\)'
        ),
        'read_ok': re.compile(
            r'Read OK:\s*(0x[0-9a-fA-F]+)'
        ),
        'mmap_failed': re.compile(
            r'mmap FAILED:\s*(.*)'
        ),
        'fault_signal': re.compile(
            r'FAULT!\s*Signal\s*(\d+)\s*\((\w+)\)'
        ),
        'stage1_fault': re.compile(
            r'Stage-1.*?caught|guest kernel.*?handled|Hypervisor was NOT involved',
            re.IGNORECASE
        ),
        'stage2_intercept': re.compile(
            r'intercepted by KVM|Stage-2|trapped to hypervisor|emulated|VMEXIT',
            re.IGNORECASE
        ),
    }

    def parse_file(self, filepath: str) -> list[FaultEvent]:
        events = []
        try:
            with open(filepath, errors='replace') as f:
                content = f.read()
        except (FileNotFoundError, PermissionError) as e:
            print(f"  [!] Cannot read {filepath}: {e}")
            return events

        # Strip ANSI escape codes (from `script` command)
        content = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', content)
        content = re.sub(r'\r', '', content)

        lines = content.split('\n')
        current_test = None
        current_gpa = None
        current_label = None

        for i, line in enumerate(lines):
            # Track which test we're in
            test_match = self.PATTERNS['test_header'].search(line)
            if test_match:
                current_test = f"Test {test_match.group(1)}: {test_match.group(2)}"
                continue

            # Track which GPA is being probed
            probe_match = self.PATTERNS['probe_line'].search(line)
            if probe_match:
                current_gpa = int(probe_match.group(1), 16)
                current_label = probe_match.group(2)
                continue

            # Successful read - this means Stage-2 allowed it (or QEMU emulated MMIO)
            read_match = self.PATTERNS['read_ok'].search(line)
            if read_match and current_gpa is not None:
                val = read_match.group(1)
                region = identify_memory_region(current_gpa)
                # Determine if this was MMIO (Stage-2 intercept) or normal RAM
                is_mmio = current_gpa >= 0xA0000000 or 'MMIO' in region or \
                          'APIC' in region or 'HPET' in region or \
                          'ROM' in region or 'PCI' in region or \
                          current_label and any(x in current_label.upper()
                                                for x in ['MMIO', 'HPET', 'LAPIC', 'IOAPIC',
                                                           'UART', 'PCI', 'BIOS', 'ROM'])

                if is_mmio:
                    event = FaultEvent(
                        timestamp=f"guest line {i+1}",
                        event_type="guest_mmio_read",
                        raw_line=line.strip(),
                        address=current_gpa,
                        stage=TranslationStage.STAGE2,
                        exit_reason="MMIO Read (Guest Console)",
                        explanation=(
                            f"Guest read from GPA 0x{current_gpa:X} ({region} / {current_label}), got {val}.\n"
                            f"    This is an MMIO address — there is no real RAM here.\n"
                            f"    Stage-1: VA → GPA 0x{current_gpa:X} (guest kernel mapping, success)\n"
                            f"    Stage-2: GPA 0x{current_gpa:X} → NO HPA MAPPING (EPT/NPT violation!)\n"
                            f"    → VMEXIT to KVM → QEMU emulated the device → returned {val}\n"
                            f"    The guest received {val} and continued, unaware of the trap."
                        ),
                    )
                else:
                    event = FaultEvent(
                        timestamp=f"guest line {i+1}",
                        event_type="guest_ram_read",
                        raw_line=line.strip(),
                        address=current_gpa,
                        stage=TranslationStage.STAGE2,
                        exit_reason="RAM Read (Guest Console)",
                        explanation=(
                            f"Guest read from GPA 0x{current_gpa:X} ({region} / {current_label}), got {val}.\n"
                            f"    This is in the guest's RAM range.\n"
                            f"    Stage-1: VA → GPA 0x{current_gpa:X} (success)\n"
                            f"    Stage-2: GPA 0x{current_gpa:X} → HPA (success, mapping exists in EPT)\n"
                            f"    If this was the first access, it caused a demand-paging fault\n"
                            f"    (KVM created the EPT entry on the fly)."
                        ),
                    )
                events.append(event)
                current_gpa = None
                current_label = None
                continue

            # mmap failed - kernel refused the mapping
            mmap_match = self.PATTERNS['mmap_failed'].search(line)
            if mmap_match and current_gpa is not None:
                region = identify_memory_region(current_gpa)
                event = FaultEvent(
                    timestamp=f"guest line {i+1}",
                    event_type="guest_mmap_denied",
                    raw_line=line.strip(),
                    address=current_gpa,
                    stage=TranslationStage.STAGE1,
                    exit_reason="Access Denied by Guest Kernel",
                    explanation=(
                        f"mmap of GPA 0x{current_gpa:X} ({region}) FAILED: {mmap_match.group(1)}\n"
                        f"    The guest KERNEL itself refused to create a Stage-1 mapping.\n"
                        f"    Stage-2 was never involved — the guest blocked it internally.\n"
                        f"    This happens with CONFIG_STRICT_DEVMEM or when the kernel\n"
                        f"    knows the region is invalid/dangerous."
                    ),
                )
                events.append(event)
                current_gpa = None
                current_label = None
                continue

            # Signal fault (SIGSEGV/SIGBUS)
            fault_match = self.PATTERNS['fault_signal'].search(line)
            if fault_match:
                sig_num = fault_match.group(1)
                sig_name = fault_match.group(2)

                # Check context to determine Stage-1 vs Stage-2
                context = '\n'.join(lines[max(0, i-3):i+3])
                is_stage1 = bool(self.PATTERNS['stage1_fault'].search(context))

                event = FaultEvent(
                    timestamp=f"guest line {i+1}",
                    event_type="guest_signal_fault",
                    raw_line=line.strip(),
                    address=current_gpa,
                    stage=TranslationStage.STAGE1 if is_stage1 else TranslationStage.STAGE2,
                    exit_reason=f"Signal {sig_name} ({sig_num})",
                    explanation=(
                        f"Guest received {sig_name} (signal {sig_num}).\n"
                        + (
                            f"    This is a STAGE-1 fault — the guest kernel caught it.\n"
                            f"    The hypervisor was NOT involved.\n"
                            f"    Example: writing to mprotect'd read-only page."
                            if is_stage1 else
                            f"    The hypervisor may have been involved in delivering this fault.\n"
                            f"    The guest tried to access memory that caused a Stage-2 violation,\n"
                            f"    and KVM injected the fault back to the guest."
                        )
                    ),
                )
                events.append(event)
                continue

        return events


class KVMStatsParser:
    """Parse KVM debugfs statistics."""

    # Important stats and what they mean
    STAT_EXPLANATIONS = {
        'exits': (
            "Total VM exits (times the guest trapped to hypervisor).\n"
            "    Every VMEXIT = guest execution paused, hypervisor takes over.\n"
            "    High count is NORMAL - even idle guests exit frequently."
        ),
        'mmio_exits': (
            "MMIO exits: guest accessed a device register.\n"
            "    Each one = Stage-2 fault → KVM → QEMU device emulation.\n"
            "    This is the Stage-2 translation in action!"
        ),
        'io_exits': (
            "Port I/O exits: guest used IN/OUT instructions.\n"
            "    Legacy x86 device access (not memory-mapped).\n"
            "    Also intercepted by KVM, but not Stage-2 related."
        ),
        'halt_exits': (
            "Guest executed HLT (CPU idle).\n"
            "    Not a fault - guest is just waiting for interrupts."
        ),
        'signal_exits': (
            "KVM was interrupted by a host signal.\n"
            "    Not a fault - host needed the CPU back."
        ),
        'irq_exits': (
            "Interrupt-related exits.\n"
            "    Host hardware interrupt while guest was running."
        ),
        'fpu_reload': (
            "FPU state reloads.\n"
            "    Lazy FPU switching between host and guest."
        ),
        'pf_fixed': (
            "Page faults fixed by KVM.\n"
            "    >>> Stage-2 page faults that KVM resolved by updating EPT!\n"
            "    This is demand-paging: first access to a page causes a fault,\n"
            "    KVM creates the mapping, then the guest retries and succeeds."
        ),
        'mmu_shadow_zapped': (
            "Shadow page table entries invalidated.\n"
            "    KVM maintaining consistency between Stage-1 and Stage-2."
        ),
    }

    def parse_file(self, filepath: str) -> dict[str, int]:
        stats = {}
        try:
            with open(filepath) as f:
                for line in f:
                    line = line.strip()
                    if ':' in line:
                        key, _, val = line.partition(':')
                        key = key.strip()
                        val = val.strip()
                        try:
                            stats[key] = int(val)
                        except ValueError:
                            stats[key] = val
        except (FileNotFoundError, PermissionError) as e:
            print(f"  [!] Cannot read {filepath}: {e}")
        return stats

    def explain_stats(self, stats: dict) -> str:
        lines = []
        lines.append("=" * 60)
        lines.append("  KVM Statistics Explained")
        lines.append("=" * 60)

        for key, val in sorted(stats.items()):
            if isinstance(val, int) and val == 0:
                continue  # Skip zero stats
            explanation = self.STAT_EXPLANATIONS.get(key, "")
            lines.append(f"\n  {key}: {val}")
            if explanation:
                for exp_line in explanation.split('\n'):
                    lines.append(f"    {exp_line}")

        return '\n'.join(lines)


# ============================================================
# Main Report Generator
# ============================================================

def generate_report(events: list[FaultEvent], stats: dict = None) -> str:
    """Generate a human-readable report from parsed events."""
    lines = []
    lines.append("")
    lines.append("=" * 70)
    lines.append("  STAGE-2 TRANSLATION FAULT LAB - ANALYSIS REPORT")
    lines.append("=" * 70)
    lines.append("")

    if not events and not stats:
        lines.append("  No events found! Make sure you:")
        lines.append("    1. Ran the guest VM (./scripts/run_x86_guest.sh)")
        lines.append("    2. Executed the fault trigger inside the guest")
        lines.append("    3. Log files exist in ./logs/")
        return '\n'.join(lines)

    # --- Summary ---
    lines.append("  SUMMARY")
    lines.append("  " + "-" * 40)
    lines.append(f"  Total events parsed: {len(events)}")

    stage_counts = Counter(e.stage.name for e in events)
    for stage, count in stage_counts.most_common():
        lines.append(f"    {stage}: {count} events")

    type_counts = Counter(e.exit_reason for e in events if e.exit_reason)
    if type_counts:
        lines.append(f"\n  Event types:")
        for etype, count in type_counts.most_common(10):
            lines.append(f"    {etype}: {count}")

    # --- Interesting events ---
    stage2_events = [e for e in events if e.stage == TranslationStage.STAGE2]
    if stage2_events:
        lines.append(f"\n\n  STAGE-2 EVENTS (The interesting ones!)")
        lines.append("  " + "-" * 40)
        lines.append(f"  Found {len(stage2_events)} Stage-2 translation events.\n")

        # Group by type
        by_type = defaultdict(list)
        for e in stage2_events:
            by_type[e.exit_reason].append(e)

        for etype, etype_events in by_type.items():
            lines.append(f"\n  --- {etype} ({len(etype_events)} occurrences) ---")

            # Show up to 5 examples
            for i, e in enumerate(etype_events[:5]):
                lines.append(f"\n  Example {i + 1}:")
                if e.address is not None:
                    lines.append(f"    Address: 0x{e.address:X}")
                lines.append(f"    What happened:")
                for exp_line in e.explanation.split('\n'):
                    lines.append(f"      {exp_line}")

            if len(etype_events) > 5:
                lines.append(f"\n    ... and {len(etype_events) - 5} more similar events")

    # --- Memory regions accessed ---
    addrs = [(e.address, e.exit_reason) for e in events if e.address is not None]
    if addrs:
        lines.append(f"\n\n  MEMORY REGIONS ACCESSED")
        lines.append("  " + "-" * 40)
        regions = Counter()
        for addr, reason in addrs:
            region = identify_memory_region(addr)
            regions[region] += 1

        for region, count in regions.most_common():
            lines.append(f"    {region}: {count} accesses")

    # --- KVM Stats ---
    if stats:
        stats_parser = KVMStatsParser()
        lines.append("\n\n" + stats_parser.explain_stats(stats))

    # --- Educational summary ---
    lines.append("\n\n" + "=" * 70)
    lines.append("  WHAT YOU LEARNED")
    lines.append("=" * 70)
    lines.append("""
  1. TWO-STAGE TRANSLATION
     Guest App → [Stage-1: VA→GPA] → [Stage-2: GPA→HPA] → Physical RAM
     Stage-1 is controlled by the guest OS (its page tables).
     Stage-2 is controlled by the hypervisor (EPT on Intel, NPT on AMD).

  2. WHEN STAGE-2 FAULTS HAPPEN
     - Guest accesses MMIO (device registers) → Stage-2 has no RAM mapping
     - Guest accesses memory beyond its allocated RAM → no mapping exists
     - First access to a RAM page → lazy mapping (KVM adds EPT entry on demand)
     - Guest tries to write to read-only region → permission fault

  3. WHAT HAPPENS ON A STAGE-2 FAULT
     a) CPU detects EPT/NPT violation → exits to hypervisor (VMEXIT)
     b) KVM examines the faulting GPA (Guest Physical Address)
     c) If MMIO: forward to QEMU for device emulation
     d) If valid RAM: create EPT mapping (lazy allocation)
     e) If truly invalid: inject fault back to guest (or kill VM)
     f) Resume guest execution

  4. ARM vs x86
     - x86: EPT (Intel) or NPT (AMD) = Stage-2 page tables
       VMEXITs trap to VMX root mode
     - ARM: VTTBR_EL2 holds Stage-2 tables
       Faults trap to EL2 (hypervisor exception level)
       ESR_EL2 tells you exactly what went wrong
       HPFAR_EL2 gives you the faulting IPA (= GPA)
""")

    lines.append("=" * 70)
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(
        description='Stage-2 Translation Fault Log Parser',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                     Auto-detect logs in ../logs/
  %(prog)s --log qemu.log      Parse a specific QEMU log
  %(prog)s --all               Parse all available logs
  %(prog)s --demo              Show demo output with example events
        """
    )
    parser.add_argument('--log', help='Path to a specific log file to parse')
    parser.add_argument('--all', action='store_true', help='Parse all logs in logs/ directory')
    parser.add_argument('--demo', action='store_true', help='Run with demo/example data')
    parser.add_argument('--json', action='store_true', help='Output as JSON')
    args = parser.parse_args()

    # Find the logs directory
    script_dir = Path(__file__).parent
    lab_dir = script_dir.parent
    log_dir = lab_dir / 'logs'

    all_events = []
    all_stats = {}

    if args.demo:
        # Generate demo events for educational purposes
        print("\n  Running in DEMO mode (example events for learning)\n")
        all_events = generate_demo_events()

    elif args.log:
        # Parse a specific file
        filepath = Path(args.log)
        if not filepath.exists():
            print(f"Error: {filepath} not found")
            sys.exit(1)

        print(f"\n  Parsing: {filepath}\n")
        qemu_parser = QEMULogParser()
        ftrace_parser = FtraceParser()

        # Try both parsers
        events = qemu_parser.parse_file(str(filepath))
        if not events:
            events = ftrace_parser.parse_file(str(filepath))
        all_events.extend(events)

    else:
        # Auto-detect logs
        if not log_dir.exists():
            print(f"\n  No logs directory found at {log_dir}")
            print(f"  Run the guest first, or use --demo for example output.\n")
            sys.exit(1)

        print(f"\n  Scanning for logs in: {log_dir}\n")

        # Parse each type of log
        qemu_parser = QEMULogParser()
        ftrace_parser = FtraceParser()
        dmesg_parser = DmesgParser()
        stats_parser = KVMStatsParser()
        console_parser = GuestConsoleParser()

        for log_file in sorted(log_dir.iterdir()):
            if not log_file.is_file():
                continue

            name = log_file.name
            # Skip old reports
            if name == 'analysis_report.txt':
                continue

            print(f"  Processing: {name}")

            if 'ftrace' in name or 'trace' in name:
                events = ftrace_parser.parse_file(str(log_file))
            elif 'console' in name:
                events = console_parser.parse_file(str(log_file))
            elif 'dmesg' in name or 'kvm_events' in name:
                events = dmesg_parser.parse_file(str(log_file))
            elif 'stats' in name:
                all_stats = stats_parser.parse_file(str(log_file))
                events = []
            elif 'qemu' in name:
                events = qemu_parser.parse_file(str(log_file))
            else:
                # Try all parsers
                events = qemu_parser.parse_file(str(log_file))
                if not events:
                    events = console_parser.parse_file(str(log_file))

            all_events.extend(events)
            if events:
                print(f"    → {len(events)} events found")
            else:
                print(f"    → no matching events")

    # Generate report
    report = generate_report(all_events, all_stats)
    print(report)

    # Save report
    report_path = log_dir / 'analysis_report.txt' if log_dir.exists() else Path('analysis_report.txt')
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with open(report_path, 'w') as f:
        f.write(report)
    print(f"\n  Report saved to: {report_path}\n")


def generate_demo_events() -> list[FaultEvent]:
    """Generate example events for demo/educational mode."""
    events = []

    # Demo EPT violation on MMIO
    events.append(FaultEvent(
        timestamp="demo",
        event_type="ept_violation",
        raw_line="kvm_exit: reason EPT_VIOLATION rip 0xffffffff810abc12 info1 0x0 info2 0xfee00020",
        address=0xFEE00020,
        exit_reason="EPT Violation",
        stage=TranslationStage.STAGE2,
        explanation=(
            ">>> STAGE-2 FAULT at GPA 0xFEE00020 (Local APIC MMIO)!\n"
            "    The guest kernel read the LAPIC ID register.\n"
            "    EPT has NO mapping here (it's a device, not RAM).\n"
            "    \n"
            "    WHAT HAPPENED:\n"
            "    1. Guest kernel code at RIP 0xffffffff810abc12 did: mov eax, [0xFEE00020]\n"
            "    2. Stage-1: Guest VA 0xFEE00020 → GPA 0xFEE00020 (identity mapped in kernel)\n"
            "    3. Stage-2: GPA 0xFEE00020 → EPT VIOLATION! No mapping!\n"
            "    4. VMEXIT to KVM (exit reason 48 = EPT_VIOLATION)\n"
            "    5. KVM recognizes this as LAPIC MMIO → emulates the read\n"
            "    6. KVM returns LAPIC ID value to guest, resumes execution"
        ),
    ))

    # Demo MMIO read
    events.append(FaultEvent(
        timestamp="demo",
        event_type="mmio_read",
        raw_line="kvm_mmio: mmio read len 4 gpa 0xfed00000 val 0x8086a201",
        address=0xFED00000,
        exit_reason="MMIO Read",
        stage=TranslationStage.STAGE2,
        explanation=(
            "Guest read 4 bytes from GPA 0xFED00000 (HPET MMIO).\n"
            "    HOW IT WORKS:\n"
            "      1. Guest executed a memory read for the HPET timer\n"
            "      2. Stage-1 translation: VA → GPA 0xFED00000 (success)\n"
            "      3. Stage-2 translation: GPA 0xFED00000 → FAULT!\n"
            "         (This GPA is marked as MMIO in EPT/Stage-2 tables)\n"
            "      4. CPU exits to hypervisor (VMEXIT)\n"
            "      5. KVM → QEMU emulates HPET, returns 0x8086A201\n"
            "      6. Guest receives the value, continues running"
        ),
        details={'addr': 0xFED00000, 'size': 4, 'value': 0x8086A201, 'region': 'HPET MMIO'},
    ))

    # Demo page fault (demand paging)
    events.append(FaultEvent(
        timestamp="demo",
        event_type="kvm_page_fault",
        raw_line="kvm_page_fault: address 0x7f4000 error_code 0x0",
        address=0x7F4000,
        exit_reason="KVM Page Fault (Stage-2)",
        stage=TranslationStage.STAGE2,
        explanation=(
            "KVM handled a page fault at GPA 0x7F4000 (Guest RAM).\n"
            "    >>> This is DEMAND PAGING in action!\n"
            "    \n"
            "    WHAT HAPPENED:\n"
            "    1. Guest accessed GPA 0x7F4000 for the first time\n"
            "    2. Stage-2 (EPT) had no entry yet (lazy allocation)\n"
            "    3. EPT violation → VMEXIT to KVM\n"
            "    4. KVM allocates a host page, creates EPT mapping\n"
            "    5. Guest retries the access → now Stage-2 succeeds!\n"
            "    \n"
            "    This is how KVM avoids allocating all guest RAM upfront."
        ),
    ))

    # Demo access beyond RAM
    events.append(FaultEvent(
        timestamp="demo",
        event_type="ept_violation",
        raw_line="kvm_exit: reason EPT_VIOLATION info2 0x90000000",
        address=0x90000000,
        exit_reason="EPT Violation",
        stage=TranslationStage.STAGE2,
        explanation=(
            ">>> STAGE-2 FAULT at GPA 0x90000000 (Unknown/unmapped region)!\n"
            "    The guest accessed an address BEYOND its allocated RAM.\n"
            "    \n"
            "    Guest has 256MB RAM (up to GPA 0x10000000).\n"
            "    GPA 0x90000000 (2.25 GB) has NO Stage-2 mapping.\n"
            "    \n"
            "    This is what happens when a VM tries to escape its sandbox!\n"
            "    The hypervisor catches it and can: inject a fault back,\n"
            "    return all-zeros, or terminate the VM."
        ),
    ))

    # Demo KVM exit for I/O
    events.append(FaultEvent(
        timestamp="demo",
        event_type="kvm_exit",
        raw_line="kvm_exit: reason IO_INSTRUCTION rip 0xffffffff8109cd45",
        exit_reason="KVM Exit #30: IO_INSTRUCTION",
        stage=TranslationStage.UNKNOWN,
        explanation=(
            "Guest performed port I/O (IN/OUT instruction).\n"
            "    Not a Stage-2 fault - this is legacy x86 I/O.\n"
            "    The guest is talking to a device via port I/O instead of MMIO.\n"
            "    KVM intercepts this and QEMU emulates the device.\n"
            "    Common for: serial ports, PS/2 keyboard, legacy PCI config."
        ),
    ))

    return events


if __name__ == '__main__':
    main()
