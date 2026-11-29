# Level 10

kl9th7ox72218n3jlf554eymtlaynogo

## Description

```
ls -l
total 20
-rwsr-x--- 1 flag10 level10 16792 Jun  9 23:13 tessier

checksec ./tessier
[*] '/home/level10/tessier'
    Arch:       amd64-64-little
    RELRO:      Partial RELRO
    Stack:      Canary found
    NX:         NX enabled
    PIE:        No PIE (0x400000)
    SHSTK:      Enabled
    IBT:        Enabled
    Stripped:   No
```

## tessier program

### Printf format exploit

```
[T-A] Session tag: %23$p
[T-A] Tag accepted: 0x26fb8e5f8fea35c1
```

- vulnerable to printf format
- stack canary readable with `%11$` or `%15$`

### Buffer overflow

```
[T-A] Authentication token: helldezjbfezfeznfezhfezfbezufzeufbezufbezhufbezbfuzefbuezbfuzebfubezfbuzebfuezbfuyzeybfyuebfyuebfuyzefuyzebfyuzefzebfuezbfyuzebfuyezbfyuezfbyuzefuzebfuyzebfyuezfbyuezybfyuezbfbzefezyufbuezybfueyzfyuezbfuezfbzeuyfybfez
[T-A] Access denied. Session 0 terminated.
*** stack smashing detected 
```

There seems to be an exploitable buffer overflow.

Let's disassemble the program :

```
Dump of assembler code for function authenticate:
... PROLOGUE
   0x00000000004015bd <+8>:	sub    $0x60,%rsp
... CANARY SETUP
... PRINTF
   0x00000000004015f3 <+62>:	lea    -0x50(%rbp),%rax
   0x00000000004015f7 <+66>:	mov    %rax,%rdi
   0x00000000004015fa <+69>:	call   0x401170 <gets@plt>
```

A `gets()` call is used to read into a buffer of size `0x40`.

## The exploit

This is the **exact same exploit than previous exercise**, at the only difference that the padding is different (`0x48`).

1. leak the canary from the first input with `%23$p`.
2. overflow the second input :
   - pad until the canary offset  (`0x48`)
   - overrides the canary with the proper value
   - overrides the saved rbp address with any value (no `leave` will be called until next function because of the ROP gadgets)
   - overrides the return address with the first ROP gadget

For the ROP chain, we'll keep the `execve()` variant from the previous exercise.
