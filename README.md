# phantom-reg

Transacted registry operations using the undocumented RegistryTransaction kernel object.

## Mechanism

Uses `NtCreateRegistryTransaction` to create a lightweight RegistryTransaction kernel object (distinct from KTM TmTransaction). Keys opened or created via `NtCreateKeyTransacted` / `NtOpenKeyTransacted` are bound to this transaction. All modifications are **invisible to non-transacted readers** (including EDR user-mode registry monitors) until `NtCommitRegistryTransaction` atomically materializes them. `NtRollbackRegistryTransaction` discards all changes without trace.

The explicit transacted API path is used (`NtCreateKeyTransacted` / `NtOpenKeyTransacted` with `TransactionHandle` parameter), not the TEB binding path (`RtlSetCurrentTransaction` + `NtCreateKey`). The TEB binding does not provide isolation for RegistryTransaction objects -- changes via that path are immediately visible.

## Modes

| Mode | Operation | Description |
|------|-----------|-------------|
| 0 | set | Create/open key transacted, set value, commit |
| 1 | delete | Open key transacted, delete value, commit |
| 2 | delkey | Open key transacted, delete key, commit |
| 3 | query | Open key transacted, read (rollback, no commit) |
| 4 | setroll | Set value then rollback (forensic-free probe) |

## Usage

```
# Mode 0: Set a DWORD value under HKCU
phantom_reg 0 "SOFTWARE\MyKey" 0 "MyValue" 4 <dword_data>

# Mode 1: Delete a value under HKCU
phantom_reg 1 "SOFTWARE\MyKey" 0 "MyValue"

# Mode 2: Delete a key under HKCU
phantom_reg 2 "SOFTWARE\MyKey" 0

# Mode 3: Query (opens transacted, rolls back)
phantom_reg 3 "SOFTWARE\MyKey" 0 "MyValue"

# Mode 4: Set + rollback (forensic-free probe)
phantom_reg 4 "SOFTWARE\MyKey" 0 "TestVal" 4 <dword_data>
```

Args: `mode(short) key_path(z) hive(short:0=HKCU,1=HKLM) [value_name(z)] [type(int)] [data(b)]`

## Build

```
make          # -> phantom_reg.x64.o
make verify   # OPSEC checks (DFR, strings, CRT)
make test     # standalone .exe for debugging
```

## OPSEC

All NT APIs resolved via PEB walk + DJB2 hash (zero string residue). All syscalls dispatched via Hell's Hall SSN resolution + indirect syscall gadget. Return-address spoofing on all calls.

### ETW-TI Events

| Event | Trigger | Notes |
|-------|---------|-------|
| None from ETW-TI | Registry operations via Nt* | Registry Nt APIs do not generate ETW-TI events (ETW-TI covers process/thread/memory, not registry) |

### Kernel Callbacks

| Callback | Fires | Notes |
|----------|-------|-------|
| CmRegisterCallback | Yes | RegNtPreCreateKeyEx, RegNtPreSetValueKey fire per transacted op |
| CmRegisterCallback | Yes | RegNtPreCommitRegistryTransaction at commit time |
| ObRegisterCallbacks | No | RegistryTransaction handles do not trigger object callbacks |

### Detection Considerations

- CmRegisterCallback fires for each transacted operation, but changes are invisible to non-transacted observers until commit
- EDR products must correlate pre-commit callbacks with the commit event to detect the full operation chain
- Products that only monitor non-transacted registry views miss the materialization window
- Rollback mode (4) leaves zero registry artifacts -- the transaction is discarded before any changes persist
- USN journal: no registry-related entries (USN tracks filesystem only)

### Handle Access Masks

| Handle | Access | Justification |
|--------|--------|---------------|
| RegistryTransaction | GENERIC_ALL (0x10000000) | Undocumented object type; specific rights unknown, minimum safe mask for commit/rollback |
| Registry key (mode 0,4: set) | KEY_SET_VALUE (0x0002) | Minimum for NtSetValueKey |
| Registry key (mode 1: delete value) | KEY_SET_VALUE (0x0002) | Minimum for NtDeleteValueKey |
| Registry key (mode 2: delete key) | DELETE (0x00010000) | Minimum for NtDeleteKey |
| Registry key (mode 3: query) | KEY_READ (0x00020019) | Read-only access |

### Minifilter IRPs

None. Registry operations do not generate filesystem IRPs.

### User-Mode Hook Evasion

All Nt* calls dispatched via indirect syscall (Hell's Hall + Tartarus Gate). Return-address spoofing via spoof.h trampoline.

### Sigma / Detection Logic

No known Sigma rules specifically target RegistryTransaction-based operations. Generic registry monitoring rules may fire on the committed result but cannot observe the pre-commit isolation window.


## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
