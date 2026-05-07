# Analysis of Javelin: Obfuscation, Virtualization, and Detection Mechanisms

## Introduction

In the constantly evolving world of online gaming, the boundary between game integrity and cheating practices remains particularly sensitive. On one side, anti-cheat systems are becoming increasingly complex, combining obfuscation, telemetry, and detection mechanisms. On the other side, cheaters continuously adapt, looking for ways to bypass these defenses while remaining under the radar.

A recent exchange during a BACK.ENGINEERING Lab talk at RE//verse brought this topic back into focus. During a technical presentation about obfuscation, an EA employee asked a simple but revealing question:

> “Is there anything we should do outside of just buy your protection?”

The answer that followed was intentionally provocative:

> “You should just buy our stuff lol […] cheaters are never going to figure this out […]”

Without trying to interpret that statement too deeply, it raises a legitimate technical question: what makes some protection systems perceived as “impossible to understand”?

This write-up explores that question through an analysis of **Javelin**, the anti-cheat developed by Electronic Arts. The goal is not to bypass or break these mechanisms, but to understand their architectural principles and design choices.

As we will see, Javelin relies on a methodical approach that makes analysis difficult and bypass attempts costly. This analysis focuses mainly on three areas:

- the use of **obfuscation and virtualization layers**;
- **screenshot capture mechanisms** intended for deeper analysis, potentially automated or human-assisted;
- **suspicious behavior detection techniques**.

---

## Analysis of the Module Loaded in the Game

At first glance, we can observe a discontinuity in the list of modules loaded by the game:

![Image1](images/image0.png)

A first notable point is that the module keeps a stable virtual address until the system is rebooted, which matches the expected behavior of a classic module load.

However, as shown in the screenshot, its memory is marked as `MEM_PRIVATE`. This suggests that the module may initially be loaded conventionally, then removed from the usual tracking structures through an *unlink*-style mechanism, or more likely loaded through *manual mapping*. The goal would be to prevent trivial retrieval through `GetModuleHandle`, the PEB, or standard module enumeration mechanisms.

At the time of writing, I have not yet managed to recover the module before its full initialization inside the game context.

Using a driver, however, I was able to perform a clean dump of the binary in order to continue static analysis.

---

## Obfuscation Layer

Loading the binary into IDA immediately reveals heavily obfuscated code.

API resolution is performed dynamically, mainly through encrypted strings and virtualization mechanisms.

### String Decryption

The string encryption is relatively simple to reverse. It relies on a basic XOR scheme:

```c
byte* DecryptString(byte *encStr, unsigned int size, char xorKey, byte *out)
{
  if (size < 0xC8)
  {
    out[size] = 0;

    for (int i = 0; i < size; i++)
      out[i] = (i + xorKey) ^ encStr[i];

    return out;
  }
  else
  {
    *out = 0;
    return out;
  }
}
```

This made it possible to recover a significant portion of the APIs used by the module:

```text
GetLastError
vcruntime140
__C_specific_handler
NtAllocateVirtualMemory
NtFreeVirtualMemory
user32
GetMonitorInfoW
VirtualFree
VirtualAlloc
win32u
NtGdiDdDDIEscape
NtDxgkEnumAdapters3
NtGdiDdDDICloseAdapter
d3d9.dll
Direct3DCreate9
Sleep
SetThreadPriority
SetThreadAffinityMask
GetSystemInfo
EnumDisplaySettingsW
kernel32
...
```

---

## VM Layer

The most complex part lies in the virtual machine layer used to execute specific portions of the code.

A high-level reconstruction of the VM pipeline makes it possible to identify several important stages.

### VM Entry

The VM entry starts with a sequence similar to this:

```asm
call    GetHandler
jmp     rax
```

The `GetHandler` function uses an instruction-overlapping technique through a `jmp 0x1`:

```asm
jmp     GetHandler+1
```

To read the code correctly, the initial instruction must be undefined, then the code must be redefined one byte after `0xEB`. This reveals an indirect jump:

```asm
GetHandler db 0EBh
push    rax
lea     rax, cs:123h
lea     rax, [rax-456h]
jmp     rax
```

As shown above, the jump address is computed dynamically and then used through an indirect jump (`jmp rax`). This jump leads back to the VM entry, where the execution context is saved before being transferred to the dispatch system.

The saved context includes, among other things:

- EFLAGS;
- general-purpose registers;
- the image base delta.

```asm
pushfq
lea     rsp, [rsp-218h]
mov     rax, [rsp+218h]
mov     [rsp+1C8h], rax
inc     al
mov     rax, [rsp+220h]
mov     [rsp+0B0h], rax
rcr     eax, cl
mov     [rsp+198h], rcx
ror     eax, cl
mov     [rsp+50h], rdx
neg     al
mov     [rsp+190h], rbx
rcr     cl, 1
stc
mov     [rsp+158h], rbp
sal     dl, 9Fh
dec     edx
rcl     ecx, cl
add     al, 44h ; 'D'
ror     eax, cl
mov     [rsp+200h], rsi
xor     edx, r10d
mov     [rsp+110h], rdi
rol     cl, 0A4h
sar     edx, cl
mov     [rsp+140h], r8
mov     [rsp+1D8h], r9
ror     edx, 1
mov     al, al
mov     [rsp+1D0h], r10
```

At first glance, this sequence may look dense, but most of the instructions are junk code. Once cleaned up, the useful logic looks closer to this:

```asm
pushfq
lea     rsp, [rsp-218h] ; Shadow space

mov     rax, [rsp+218h] ; EFLAGS
mov     [rsp+1C8h], rax ; EFLAGS

mov     rax, [rsp+220h] ; RAX saved by GetHandler
mov     [rsp+0B0h], rax ; RAX saved by GetHandler

mov     [rsp+198h], rcx ; RCX
mov     [rsp+50h], rdx  ; RDX

[...]

lea     rcx, __ImageBase ; Current image base
mov     r9, rcx
mov     r8, 180000000h   ; Preferred image base
sub     r9, r8
mov     [rsp+100h], r9   ; Image delta

jmp     HiddenMov1
```

---

### Handler Resolution

A resolution routine computes the next execution address from the return address associated with the code that preceded the VM entry.

```asm
push    r15
push    r14
push    r13
push    r12
push    rsi
push    rdi
push    rbp
push    rbx
sub     rsp, 268h
lea     r12, [rsp+2A8h]
mov     rax, r12
shl     rax, 8
neg     rax
add     rax, rsp
add     rax, 2A8h
mov     r8, r12
not     r8
mov     rdx, r8
mov     r14, r8
shl     rdx, 8
sub     rax, rdx
mov     rbx, [rsp+370h]
mov     rdx, r12
and     rdx, rbx
and     r8, rbx
mov     r9, r8
not     r9
not     rbx
mov     r10, r12
and     r10, rbx
imul    r11, r10, 0FFFFFFFFFFFFFE67h
not     r10
add     r11, r9
and     r9, r10
imul    rsi, r9, 0FFFFFFFFFFFFFF50h
sub     rsi, r8
add     rsi, rdx
not     r9
imul    rdx, r9, 0FFFFFFFFFFFFFF51h

[...]

add     rsp, 268h
pop     rbx
pop     rbp
pop     rdi
pop     rsi
pop     r12
pop     r13
pop     r14
pop     r15
jmp     rax
```

Unsurprisingly, the calculation of the next handler address is hidden behind MBA (*Mixed Boolean-Arithmetic*) operations, making static analysis extremely difficult.

To isolate the useful part, I used the Bochs debugger and placed a read/write hardware breakpoint on the return address stored on the stack. This allowed me to identify the instruction retrieving the interesting value:

```asm
[...]

mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
mov     rax, 0A967ECC87A67EBF2h
mov     rax, 80CA2C8B3B31E86Ah
imul    eax, r14d, 0D7B53958h
mov     r8, [rsp+rax+2A8h]      ; rax = 0x228

[...]
```

A few calculations make the offset understandable:

```text
VM_Entry:
rsp -= 0x218

VM_GetHandler:
rsp -= 0x40  ; 0x8 * 0x8
rsp -= 0x268

0x40 + 0x268 = 0x2A8
```

In the following instruction:

```asm
mov r8, [rsp+rax+2A8h]
```

- `0x2A8` corresponds to the current frame;
- `0x228` corresponds to the return address location in the previous frame (`VM_Entry`).

The logic can be summarized as follows:

```asm
; r10, r11, rsi: intermediate values depending on context
; they do not affect the final result

; Obfuscated logical block:
; r8  = x
; r14 = ~x
; with x = r10 xor r11 xor rsi

[...]

mov     rdx, 2D3BCB619ECDC1B1h ; C

imul    r8, rdx                ; r8  = x*C
imul    r14, rdx               ; r14 = ~x*C
add     r14, r8                ; r14 = (x + ~x)*C = -C mod 2^64
                               ; r14 = 0xD2C4349E61323E4F

[...]

imul    eax, r14d, 0D7B53958h  ; eax = 0x61323E4F * 0xD7B53958 mod 2^32

rax = 0x0000000000000228
```

Here is a roughly simplified version of part of this function:

```asm
push    r15
push    r14
push    r13
push    r12
push    rsi
push    rdi
push    rbp
push    rbx
sub     rsp, 268h

[...]

mov     r8, [rsp+04d0h]
add     r8, ...
mov     rax, r8

[...]

add     rsp, 268h
pop     rbx
pop     rbp
pop     rdi
pop     rsi
pop     r12
pop     r13
pop     r14
pop     r15
jmp     rax
```

This routine contains roughly 2,000 lines of MBA operations. Manually simplifying every expression was therefore not realistic.

I developed a tool to generate traces and simplify some operations in order to obtain more readable code. During this phase, AI was useful to help understand and formalize some of the logical transformations.

| Before | After |
|---|---|
| ![Before](images/image1.png) | ![After](images/image2.png) |


From the return address and the image base, the handler computes a 32-bit key used to feed several FNV-1/FNV-1a hashes. These hashes dynamically select entries from two tables located in memory.

A first value indexes an intermediate table. A second step then combines a conditional hash with the sign of the value read in order to determine the final entry to retrieve.

In parallel, a constant derived from the key is recomputed through five successive rounds of FNV-1a over a big-endian representation of the current state. The final jump target is obtained by XORing this constant with the value read from the table, then adding the image base.

The result is therefore the deterministic reconstruction of the destination address used by the final `jmp rax` executed by the dispatcher.

Once this step was complete, I developed a Zydis-based tool that transforms instructions into an intermediate representation using C++ objects. This representation makes it possible to apply different transformation passes to the recovered instructions, significantly improving the readability of the obfuscated code and restoring a control flow closer to reality, without the dispatchers.

For obvious reasons, this tool will not be shared.

---

## General Observations

In the following sections, I describe several mechanisms observed during the analysis. I do not provide code to bypass them, only descriptions that are as close as possible to my current understanding.

Some parts may be simplified or imperfect, since the code has not been fully cleaned up. If you notice an error or a questionable interpretation, technical feedback is welcome.

---

## Screenshot Capture

Before performing a capture, a function checks the focus, the foreground window, and the consistency of the target process. It also evaluates the presence of overlays, not as a strict binary check, but through a spatial overlap calculation with an observed threshold of around 81%.

The pipeline also includes DPI scaling correction based on real monitor information (`GetMonitorInfoW`, `EnumDisplaySettingsW`). This allows it to recompute a coherent scaling factor between the logical window resolution and the physical display resolution.

```c
if (*statusCode == 0)
{
    INT32 overlayInfo[1] = {0};
    if (!IsTargetWindowCoveredByAllowedOverlay(ctx->unk_58, ctx->GetWindowRect, ctx->GetWindowLongStyle, ctx->GetFocusOrForeground_0, ctx->GetFocusOrForeground_1, ctx->src_x, overlayInfo))
    {
        *statusInfo = overlayInfo[0];
        *statusCode = 30;
    }
}

if (*statusCode == 0)
{
    if (!ctx->BitBlt(memDC, 0, 0, width, height, ctx->captured_pixels, srcX, srcY, 0xCC0020))
    {
        *statusCode = 21;
    }
}
```

All dependencies are resolved dynamically at runtime. The logic resembles an inlined `GetProcAddress`, combined with encoded pointers, reducing the surface available for static analysis.

The capture itself relies on classic GDI primitives. The data is then transferred into a buffer allocated through `VirtualAlloc`, isolating the output from the standard graphics flow for later processing.

I managed to place a test hook that substituted the captured image with another one. This experiment was probably detected: a few days later, I received an HWID ban.

---

## Timing Checks

The detection logic mainly relies on execution time measurement through `RDTSC`, in order to identify abnormal behavior related to hooks, instrumentation, or virtualized execution.

The function scans memory page by page looking for `RET` instructions (`0xC3`) and evaluates their behavior based on execution cost. These candidates are then filtered using timing thresholds and heuristic rules.

An additional validation phase cross-checks these results with information from callbacks and internal structures in order to confirm or reject the anomaly.

If a detection occurs, a security event is generated or a global state is updated to signal a potential compromise.

---

## HWID

One routine attempts to retrieve a hardware identifier by relying on `d3d9.dll` and the Direct3D API.

It calls `Direct3DCreate9` to obtain a Direct3D instance, then extracts graphics adapter information through `GetAdapterIdentifier`, including the `DeviceIdentifier`.

I was not able to determine with certainty the exact role of this routine in the global pipeline. However, it is likely related to generating a hardware identifier (HWID) based on GPU properties. Another hypothesis is that it may be used to detect specific configurations, for example some DMA setups, but I cannot state that with certainty.

---

## Stack Walking

The code implements validation and telemetry logic around a sensitive call. This logic combines call-site integrity checks, caller module classification, and reconstruction of the real return address through stack walking.

The function first checks whether the call originates from an explicitly authorized memory region by comparing the return address (`retaddr`) against known valid ranges. If it does not, it enters a deeper analysis path:

```c
if (v27 < retaddr && v27 + 128 > retaddr)
{
    Report::Write(...);
    return STATUS_ACCESS_DENIED;
}
```

It then extracts and normalizes the caller identity, such as an image name or path, before computing a DJB2 hash and comparing it against an internal whitelist:

```c
hash = 5381;
for (...)
{
    hash = char + 33 * hash;
}

if (hash == knownHashTable[i])
{
    allowed = 1;
}
```

If the hash is not recognized, the function reconstructs the real caller address by unwinding the stack through a mechanism based on `RtlVirtualUnwind` and `RtlLookupFunctionEntry`:

```c
addr = StackWalkingUntilValidAddress(ctx, &runtimeFunctions, 6);
```

The resulting address is then validated by checking whether it belongs to a legitimate memory region, notably through `NtQueryVirtualMemory`:

```c
NtQueryVirtualMemory(-1, addr, MemoryBasicInformation, &mbi, ...);

if ((mbi.Type & MEM_IMAGE) == 0)
{
    // anomaly
}
```

Depending on the outcome of these checks — unknown address, non-image memory, suspicious module — the function generates structured security events:

```c
Report::Write(Report, &reportBuffer);
```

Finally, after the target function has executed, a second inspection phase is applied to the returned module: base address, memory content, and identity. This helps detect non-whitelisted or injected modules:

```c
if (!CheckKnownImageName(imagePath))
{
    Report::Write(...);
}
```

This double verification, before and after execution, makes it possible to detect calls originating from injected code, unauthorized modules, or abnormal execution contexts, while producing detailed reporting.

Another function walks the stack by unwinding the execution context with `RtlVirtualUnwind` and `RtlLookupFunctionEntry`, moving frame by frame:

```c
RtlVirtualUnwind(0, imageBase, context->Rip, functionEntry, context, &handlerData, &establisherFrame, NULL);
```

At each iteration, it retrieves the current return address (`context->Rip`) and checks whether it lies outside a memory range considered internal or instrumented:

```c
if (rip < moduleStart || rip >= moduleEnd)
{
    return rip;
}
```

If the address still belongs to an internal region, stack walking continues by resolving the metadata for the next function:

```c
functionEntry = RtlLookupFunctionEntry(rip, &imageBase, NULL);
```

This process is repeated until a valid address is reached or the maximum allowed depth is exhausted.

If unwinding fails, for example because unwind metadata is missing or the context is invalid, the function falls back to reading the raw return address directly from the stack:

```c
fallback = *(UINT64*)(context->Rsp);
```

It then returns either the first address considered external and reliable, or this fallback value if no proper resolution was possible.

I observed that several legitimate modules could be reported, especially modules related to peripheral backlight or RGB management.

---

## `NtCurrentPeb()->KernelCallbackTable`

This routine walks the kernel callback table accessible through the PEB (`KernelCallbackTable`) in order to detect potentially redirected or suspicious entries.

For each valid callback, it first checks whether the address points outside an expected memory range, likely `user32` or another legitimate module. If so, the entry is reported as suspicious.

It then inspects the first opcode of the targeted function to detect a potential jump or call pattern typical of a hook. In the observed case, the logic notably checks for a `CALL rel32` (`0xE8`):

```c
if ((*callback & 0xFE) == 0xE8)
{
    *isHook = 1;
    *resolved = callback + *(callback + 1) + 5;
}
```

In that case, the routine dynamically resolves the real target and returns it as the effective address.

---

## Exception Handling

This function wraps and monitors calls to `__C_specific_handler` by adding detection logic before delegating execution to the real handler.

First, it inspects the address associated with the exception context and checks whether it falls within monitored memory ranges. If so, it sends a report:

```c
if (ip >= rangeStart && ip < rangeEnd)
{
    reportBuffer.type = 7;
    reportBuffer.data[0] = ip - moduleBase;
    reportBuffer.data[1] = *a1;
    Report::Write(Report, &reportBuffer);
}
```

Then, the function dynamically resolves the address of `__C_specific_handler` and calls it directly:

```c
handler = InlinedGetProcAddress(moduleBase, "__C_specific_handler");
if (handler != NULL)
{
    return handler(a1, a2, a3, a4);
}
```

In practice, this function acts as a monitoring wrapper around the standard SEH handler. It logs specific exception contexts considered sensitive, then transfers execution to the real `__C_specific_handler` in order to preserve normal runtime behavior while adding a detection layer.

This mechanism could also be used to implement internal honeypots, for example by instrumenting specific regions or callbacks to detect and trace abnormal interactions.

---

## Conclusion

Javelin relies on several complementary layers: obfuscation, virtualization, dynamic resolution, runtime checks, and telemetry. These mechanisms clearly complicate analysis and significantly increase the entry cost.

This approach is effective at filtering out most low-skilled actors and slowing down opportunistic analysis. However, the protection is not insurmountable. Nothing here is incomprehensible by nature; with enough time, method, and motivation, the system can still be progressively understood.

In practice, this type of protection does not make analysis impossible. It simply makes it longer, more expensive, and more demanding.

I cannot precisely quantify how much time I spent on this analysis, since I worked on it outside of my job, a few hours in the evening and on some weekends. What I can say, however, is that I started analyzing Javelin during the beta.

I hope you found this write-up interesting. If some interpretations seem inaccurate or deserve clarification, technical feedback is welcome.

