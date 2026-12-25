# Reviewing Cardea

Cardea follows limina's [design review](https://github.com/liminavm/limina/blob/main/docs/reviews/README.md): three read-only reviewers with one focus each
(overall, ahead, tenets), then an agent for each that tries to refute the findings. Bugs, mismatches
and cleanups are fixed; design changes go to the owner. It also follows limina's
[disciplines](https://github.com/liminavm/limina/blob/main/docs/disciplines.md). This file holds what is Cardea's own.

**Held against:** `CLAUDE.md`, `README.md` (the machine contract), this file, and the oracles: the
UEFI specification, and edk2 where it is silent. A difference from either that is not listed below
is a mismatch.

**Where to look**

- Overall: the cases in `harness/hostile` and the fuzz findings, grouped by what the ABI boundary or a
  parser still lets through.
- Ahead: a new device or protocol: what it touches in `firmware/`, and which of its decisions could
  live in a host-tested crate.
- Tenets: `unsafe` outside the modules named in `CLAUDE.md`; allocation that can halt the firmware on
  an image's call; pointers followed without being looked up.

## Risky patterns

- **Out of memory reported as an answer.** A list cut short, or an empty one, stood for what could not
  be allocated, and a service answered SUCCESS or NOT_FOUND on it. *Closes it:* walk without
  allocating, or carry the error to the caller.
- **Upkeep a caller must remember after a state change.** Clearing the memory attributes of freed
  pages was a call beside each free, and the pool's free lacked it. *Closes it:* the state change
  returns a value that only the upkeep's owner can finish with (`cardea_memmap::Freeing`).
- **A list of owners kept by hand.** Each driver reset its device in its own function, called from a
  list a new driver could be left out of. *Closes it:* the only way to get a device records it
  (`Transport::negotiate`), and the hand-over walks the record.
- **A transaction undone by hand.** A rollback that can fail left a handle destroyed or an interface
  installed. *Closes it:* check and reserve everything first, then commit with steps that cannot fail.
- **A pointer or handle from an image, trusted.** An interface's `This` and its `Media` were followed
  as given, and a boot option's path was read past its end (f6e923e, 2092aaa). *Closes it:* look the
  value up in a table of what we handed out; parse a path inside its slice.
- **A count or a chain that decides our work.** A looping cluster chain cost what the whole volume
  holds, for each one-byte read (03105de). *Closes it:* bound the walk by what the entry can address.
- **A summary believed over the data.** The FAT32 free count came from FSInfo, and a wrong one was
  written back (2890931). *Closes it:* compute it from the table; a summary is only a hint.
- **A stored state the specification forbids.** Two live copies of one variable made the enumeration
  endless, and an entry behind a directory's END marker could never be found (29a9acc, 1c4a247).
  *Closes it:* decide once what such input means, in the function that every reader uses.
- **A refusal that destroys.** One bad byte in the store's header formatted the store, and every
  variable the OS had written went with it (ed9c34f). *Closes it:* only a blank or erased store is
  formatted.
- **Two address spaces in one integer.** An offset into the file and an address in the loaded image
  were both `u32` (96b5e5c). *Closes it:* `Rva` and `FileOffset`.
- **One caller contract, two answers.** A misaligned optional pointer was absent for five services and
  an error for a sixth (bbcdfab). *Closes it:* the rule lives in `abi.rs`.
- **An allocation that halts.** An image that had used up the memory could stop the machine with any
  file call (0730ecd). *Closes it:* fallible allocation on every path an image can reach.
- **What the compiler or the ABI leaves open.** The compiler chose a load that the hypervisor got
  wrong, and used a register that Linux needs kept (271c350, 64975eb). *Closes it:* fixed
  instructions in `mmio.rs`, and entry points that save what the caller relies on.
- **A lifetime tidied up at the wrong moment.** Freeing the framebuffer during ExitBootServices
  changed the memory map the OS had just read (18f9d21). *Closes it:* from that point, memory is the
  OS's to reclaim.
- **A platform's bug, tolerated here.** Accepting any used length hid a fault in libkrun's block
  device; the check came back once libkrun was fixed (b9212c4, 9fd4a19). *Closes it:* fix the side
  that is wrong, since we own both.

## Deliberate exceptions

- **An authenticated variable write is refused as `UNSUPPORTED`.** edk2 would check the payload;
  Cardea has no Secure Boot. *Pinned by* `attribute_rules`.
- **AuditMode and DeployedMode are read-only to callers**, beside the names edk2's VarCheckUefiLib
  marks so. The specification lets some modes be left by writing them; Cardea has no such
  transition. *Pinned by* `a_caller_cannot_write_or_delete_what_the_firmware_says`.
- **Active PCR banks that Cardea cannot hash are left alone**, with a message on the serial line.
  edk2 would reallocate the banks and reset the machine. *No test* of the choice itself.
- **The boot manager and the variable reads it makes halt when memory is short**, before the first
  image and between images: a variable answered "absent" for want of memory would be measured wrong
  or boot the wrong option, and a boot manager without memory cannot go on (e2ab535). An image can
  bring this about by keeping the firmware's memory when it returns. *No test.*
- **SetWatchdogTimer answers SUCCESS and arms nothing.** A VM has no watchdog, and the boot
  manager's five-minute default would only reset a guest that is slow. A loader that hangs after
  arming it is not reset. *No test.*
- **RegisterKeyNotify accepts a registration and never calls it.** No loader depends on hot keys.
  `register_key_notify_needs_a_key_and_a_function` pins the arguments and the handle, not the
  silence.
- **ConnectController and DisconnectController only check the handle.** The firmware binds its own
  drivers when it finds the devices, and an image's driver binding is never called. *No test.*
- **LoadImage by path reads only the volumes the firmware mounted.** A path on a file system an image
  installed is NOT_FOUND, and neither LoadFile nor LoadFile2 is looked for. *No test.*
- **SetVirtualAddressMap and ConvertPointer are UNSUPPORTED**, which the RT properties table tells the
  OS; edk2 supports both. Linux then keeps a 1:1 mapping for runtime calls. *No test.*
- **A variable store that does not parse is left as it is** and the boot runs on RAM; see "A refusal
  that destroys" above. Repairing or replacing it is the VMM's to do.
- **The framebuffer is leaked at shutdown** (18f9d21). *No test:* the sign of a regression is the
  serial line "an ExitBootServices notification changed the memory map".
- **InstallMultipleProtocolInterfaces and UninstallMultipleProtocolInterfaces take at most 15 pairs**
  and refuse a longer list whole. edk2 walks a list of any length; Cardea reads the variadic arguments
  through a fixed signature. *Pinned by* `a_pair_list_without_room_for_its_terminator_is_refused`.
- **A closed file handle's address may name a later handle.** The key of a file handle is its
  address, looked up in a table; when the heap reuses the address, the old pointer and the new handle
  are the same handle. An image that uses a handle after closing it reaches its own later file,
  never anything else. *No test.*
