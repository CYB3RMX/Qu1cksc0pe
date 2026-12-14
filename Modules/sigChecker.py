#!/usr/bin/python3

import os
import re
import sys
import json
import mmap
import struct
import binascii
from utils.helpers import err_exit, user_confirm

try:
    import pefile as pf
except ImportError:
    err_exit("Error: >pefile< module not found.")

try:
    import lief
    LIEF_AVAILABLE = True
except ImportError:
    # LIEF has no wheel for some platforms (e.g. linux-aarch64/Termux). The rest
    # of the signature checks keep working, only ELF carving needs the backend.
    lief = None
    LIEF_AVAILABLE = False

try:
    from rich import print
    from rich.table import Table
    from rich.progress import track
except ImportError:
    err_exit("Error: >rich< module not found.")

try:
    from colorama import Fore, Style
except ImportError:
    err_exit("Error: >colorama< module not found.")

# Colors
red = Fore.LIGHTRED_EX
cyan = Fore.LIGHTCYAN_EX
white = Style.RESET_ALL

# Legends
infoC = f"{cyan}[{red}*{cyan}]{white}"
infoS = f"[bold cyan][[bold red]*[bold cyan]][white]"
errorS = f"[bold cyan][[bold red]![bold cyan]][white]"

# Compatibility
path_seperator = "/"
if sys.platform == "win32":
    path_seperator = "\\"

# Gathering Qu1cksc0pe path variable
with open(os.path.join(os.path.expanduser("~"), ".qu1cksc0pe_path"), "r") as _ph:
    sc0pe_path = _ph.read().strip()

# When called from pcap_analyzer.py (or any automated pipeline) with "True" as
# the second argument, skip interactive extraction prompts.
auto_extract = len(sys.argv) > 2 and sys.argv[2].strip().lower() == "true"

class SignatureChecker:
    def __init__(self, target_file):
        self.target_file = target_file
        self.target_file_size = os.path.getsize(self.target_file)
        if self.target_file_size < 52428800:
            # FIX: Single open() call; getbins is kept for seek-based carving,
            # getbins_buffer holds the full bytes — no anonymous handle leak.
            self.getbins = open(self.target_file, "rb")
            self.getbins_buffer = self.getbins.read()
            self.getbins.seek(0)
        else:
            print(f"\n{infoS} Performing pumped file analysis against large file...")
            self.pumped_file_carver()

    def file_carver_for_windows_executables(self, offset_array):
        self.offset_array = offset_array

        for off in self.offset_array:
            self.getbins.seek(off)
            try:
                data_to_trim = self.getbins.read()
                carve_size = self.parse_pe_size(data_to_trim)
                if carve_size:
                    print(f"\n{infoS} Carving executable file found on offset: [bold green]{off}[white] | Size: [bold green]{carve_size}[white] bytes")
                    pfile = pf.PE(data=data_to_trim)
            except Exception:
                continue

            # FIX: Use 'with' so the dump file is always closed, even on error.
            try:
                buffer_to_write = pfile.trim()
                with open(f"qu1cksc0pe_carved-{off}.bin", "wb") as dumpfile:
                    dumpfile.write(buffer_to_write)
                pfile.close()
                print(f"[bold magenta]>>>[white] Data saved into: [bold green]qu1cksc0pe_carved-{off}.bin")
            except Exception:
                continue

    def signature_checker(self):
        print(f"\n{infoS} Performing magic number analysis...")

        # FIX: Use 'with' to ensure the JSON file handle is always closed.
        with open(f"{sc0pe_path}{path_seperator}Systems{path_seperator}Multiple{path_seperator}file_sigs.json") as fsigs_fh:
            fsigs = json.load(fsigs_fh)

        # Create tables
        sigTable = Table()
        sigTable.add_column("File Type", justify="center")
        sigTable.add_column("Pattern", justify="center")
        sigTable.add_column("Offset", justify="center")

        # Lets scan!
        mz_offsets = []
        elf_offsets = []
        valid_pattern_switch = 0
        for categ in fsigs:
            for pattern in fsigs[categ]["patterns"]:
                try:
                    regex = re.finditer(binascii.unhexlify(pattern), self.getbins_buffer)
                    for position in regex:
                        # If there is an executable file warn user!
                        if "Executable File" in str(categ) and position.start() != 0:
                            sigTable.add_row(f"[bold red]{str(categ)}[white]", f"[bold green]{str(binascii.unhexlify(pattern))}", f"[bold red]{str(hex(position.start()))}[white]")
                        else:
                            sigTable.add_row(str(categ), f"[bold green]{str(binascii.unhexlify(pattern))}", str(hex(position.start())))

                        # Also check for executable file existence
                        if pattern == "4D5A9000" and position.start() != 0:
                            mz_offsets.append(position.start())
                        elif pattern == "7f454c4602010100" and position.start() != 0:
                            elf_offsets.append(position.start())

                        valid_pattern_switch += 1
                except Exception:
                    continue

        if valid_pattern_switch == 0:
            print(f"{errorS} There is no valid pattern found!")
        else:
            print(sigTable)

        # Windows side
        if mz_offsets:
            if auto_extract or user_confirm(f"{infoC} Do you want to extract executable files from target file[Y/n]?: "):
                self.file_carver_for_windows_executables(mz_offsets)

        # ELF side
        if elf_offsets:
            if not LIEF_AVAILABLE:
                print(f"{errorS} LIEF is not available on this platform; ELF carving is disabled.")
            elif auto_extract or user_confirm(f"{infoC} Do you want to extract executable files from target file[Y/n]?: "):
                self.file_carver_for_elf_executables(elf_offsets)

    def search_possible_corrupt_mz_headers(self):
        print(f"\n{infoS} Looking for possible corrupted Windows executable patterns...")
        POSSIBLE_HEADER = "4D5A" # Possible because of false positives

        # Check for headers
        mz_offsets = []
        find = re.finditer(binascii.unhexlify(POSSIBLE_HEADER), self.getbins_buffer)
        for pos in find:
            if pos.start() % 512 == 0: # Check if the header is aligned
                mz_offsets.append(pos.start())

        # FIX: Accumulate all fixes onto the same buffer instead of overwriting
        # new_buffer on each iteration — previously only the last fix was saved.
        corrupted = 0
        new_buffer = self.getbins_buffer
        for offset in mz_offsets:
            if new_buffer[offset+2:offset+4] != b"\x90\x00":
                print(f"[bold magenta]>>>[white] Possible corrupted MZ header at: [bold green]{hex(offset)}[white]. Attempting to fix that!")
                new_buffer = new_buffer[:offset+2] + b"\x90\x00" + new_buffer[offset+4:]
                corrupted += 1

        if corrupted == 0:
            print(f"{errorS} There is no corrupted Windows executable pattern found!")
        else:
            with open("fixed_corrupted_headers.exe", "wb") as fx:
                fx.write(new_buffer)
            print(f"\n{infoS} Modified data saved into: [bold green]fixed_corrupted_headers.exe")

    def pumped_file_carver(self):
        print(f"{infoS} Performing executable file detection. Please wait...")
        pattern = b'\x4D\x5A\x90\x00'
        detected_executables = []

        # FIX: Close mmfl inside the 'with' block before 'target' is closed,
        # and remove the now-redundant target.close() call after the block.
        with open(self.target_file, "rb") as target:
            mmfl = mmap.mmap(target.fileno(), 0, access=mmap.ACCESS_READ)
            try:
                mzoffsetslst = list(re.finditer(pattern, mmfl))
                for fnd in track(range(len(mzoffsetslst)), description="Processing buffer..."):
                    mmfl.seek(mzoffsetslst[fnd].start())
                    buffer_read = mmfl.read(1024)
                    exec_size = self.parse_pe_size(buffer_read)
                    if exec_size:
                        detected_executables.append([mzoffsetslst[fnd].start(), exec_size])

                if detected_executables:
                    print(f"\n{infoS} Performing embedded binary extraction...")
                    for binary in detected_executables:
                        print(f"\n{infoS} Carving executable file found on offset: [bold green]{binary[0]}[white] | Size: [bold green]{binary[1]}[white] bytes")
                        mmfl.seek(binary[0])
                        binary_buffer_size = binary[1]
                        try:
                            pfile = pf.PE(data=mmfl.read(binary_buffer_size))
                        except Exception:
                            continue
                        # FIX: Use 'with' so the dump file is always closed.
                        try:
                            buffer_to_write = pfile.trim()
                            if len(buffer_to_write) >= 52428800:
                                print(f"\n{infoS} Looks like the carved file is larger than 50MB. You need to re-execute program against the carved file!\n")
                            with open(f"qu1cksc0pe_carved-{binary[0]}.bin", "wb") as dumpfile:
                                dumpfile.write(buffer_to_write)
                            print(f"[bold magenta]>>>[white] Data saving into: [bold green]qu1cksc0pe_carved-{binary[0]}.bin[white] | Size: [bold green]{len(buffer_to_write)}[white]")
                            pfile.close()
                        except Exception:
                            continue
                else:
                    print(f"\n{errorS} There is nothing found to extract!\n")
            finally:
                mmfl.close()

        sys.exit(0)

    def parse_pe_size(self, pe_data):
        # Parse the PE header to retrieve the SizeOfImage field
        try:
            pe_header_offset = struct.unpack('<L', pe_data[0x3C:0x40])[0]
            size_of_image_offset = pe_header_offset + 0x50
            size_of_image = struct.unpack('<L', pe_data[size_of_image_offset:size_of_image_offset + 4])[0]
            return size_of_image
        except Exception:
            return None

    def file_carver_for_elf_executables(self, offset_array):
        if not LIEF_AVAILABLE:
            print(f"{errorS} LIEF is not available on this platform; ELF carving is disabled.")
            return
        for ofs in offset_array:
            binary = lief.parse(self.getbins_buffer[ofs:])
            if binary is not None:
                with open(f"qu1cksc0pe_carved_ELF-{hex(ofs)}.bin", "wb") as ff:
                    ff.write(self.getbins_buffer[ofs:binary.eof_offset+ofs])
                print(f"[bold magenta]>>>[white] Data saved into: [bold green]qu1cksc0pe_carved_ELF-{hex(ofs)}.bin")

# Execution
target_file = sys.argv[1]
sig_check = SignatureChecker(target_file=target_file)
sig_check.signature_checker()
sig_check.search_possible_corrupt_mz_headers()
