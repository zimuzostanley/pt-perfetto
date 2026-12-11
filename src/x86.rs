//! Classifies one x86-64 instruction: just enough to know whether a block ends
//! in a call (and its length, for the return address), a return, a jump, or
//! a transfer into or out of the kernel.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branch {
    /// Near call; the return address is `ip + len`.
    Call,
    Ret,
    /// Any jump (direct, indirect, conditional, far).
    Jump,
    /// syscall, sysenter, int n, int3, far call; returns to `ip + len`.
    FarCall,
    /// Out of the kernel or an exception: sysret, sysexit, iret, far ret.
    FarRet,
    Other,
}

/// Returns the branch kind and instruction length, or `None` if the bytes are
/// too short to tell. The length is exact for branches only.
pub fn classify(code: &[u8]) -> Option<(Branch, usize)> {
    let mut i = 0;
    while matches!(
        code.get(i)?,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
    ) {
        i += 1;
    }
    if (0x40..=0x4f).contains(code.get(i)?) {
        i += 1; // REX
    }
    let op = *code.get(i)?;
    i += 1;
    let (kind, rest) = match op {
        0xe8 => (Branch::Call, 4),
        0xe9 => (Branch::Jump, 4),
        0xeb | 0x70..=0x7f | 0xe0..=0xe3 => (Branch::Jump, 1),
        0xc3 => (Branch::Ret, 0),
        0xc2 => (Branch::Ret, 2),
        0xca => (Branch::FarRet, 2),
        0xcb | 0xcf => (Branch::FarRet, 0),
        0xcc | 0xce | 0xf1 => (Branch::FarCall, 0),
        0xcd => (Branch::FarCall, 1),
        0x0f => {
            let op2 = *code.get(i)?;
            i += 1;
            match op2 {
                0x80..=0x8f => (Branch::Jump, 4),
                0x05 | 0x34 => (Branch::FarCall, 0), // syscall, sysenter
                0x07 | 0x35 => (Branch::FarRet, 0),  // sysret, sysexit
                _ => (Branch::Other, 0),
            }
        }
        0xff => {
            let modrm = *code.get(i)?;
            let kind = match (modrm >> 3) & 7 {
                2 => Branch::Call,
                3 => Branch::FarCall,
                4 | 5 => Branch::Jump,
                _ => Branch::Other,
            };
            (kind, modrm_len(&code[i..])?)
        }
        _ => (Branch::Other, 0),
    };
    let len = i + rest;
    (len <= 15 && len <= code.len()).then_some((kind, len))
}

/// Length of a ModRM byte plus its SIB and displacement (64-bit addressing).
fn modrm_len(code: &[u8]) -> Option<usize> {
    let modrm = *code.first()?;
    let (md, rm) = (modrm >> 6, modrm & 7);
    if md == 3 {
        return Some(1);
    }
    let mut len = 1;
    let mut base_is_rbp = rm == 5;
    if rm == 4 {
        let sib = *code.get(1)?;
        len += 1;
        base_is_rbp = sib & 7 == 5;
    }
    len += match md {
        0 if base_is_rbp => 4, // rip-relative or [index*s + disp32]
        0 => 0,
        1 => 1,
        _ => 4,
    };
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls() {
        assert_eq!(classify(&[0xe8, 0, 0, 0, 0]), Some((Branch::Call, 5)));
        // call *%rax
        assert_eq!(classify(&[0xff, 0xd0]), Some((Branch::Call, 2)));
        // call *0x10(%rax)
        assert_eq!(classify(&[0xff, 0x50, 0x10]), Some((Branch::Call, 3)));
        // call *0x12345678(%rip)
        assert_eq!(
            classify(&[0xff, 0x15, 0x78, 0x56, 0x34, 0x12]),
            Some((Branch::Call, 6))
        );
        // call *(%rax,%rbx,8)
        assert_eq!(classify(&[0xff, 0x14, 0xd8]), Some((Branch::Call, 3)));
        // call *0x8(%rsp)  (SIB, disp8)
        assert_eq!(classify(&[0xff, 0x54, 0x24, 0x08]), Some((Branch::Call, 4)));
        // call *%r11 (REX.B)
        assert_eq!(classify(&[0x41, 0xff, 0xd3]), Some((Branch::Call, 3)));
        // notrack call *%rax
        assert_eq!(classify(&[0x3e, 0xff, 0xd0]), Some((Branch::Call, 3)));
        // call *0x0(,%rax,8) -> SIB with no base, disp32
        assert_eq!(
            classify(&[0xff, 0x14, 0xc5, 0, 0, 0, 0]),
            Some((Branch::Call, 7))
        );
    }

    #[test]
    fn others() {
        assert_eq!(classify(&[0xc3]), Some((Branch::Ret, 1)));
        assert_eq!(classify(&[0xf3, 0xc3]), Some((Branch::Ret, 2)));
        assert_eq!(classify(&[0xc2, 8, 0]), Some((Branch::Ret, 3)));
        assert_eq!(classify(&[0xff, 0xe0]), Some((Branch::Jump, 2))); // jmp *%rax
        assert_eq!(classify(&[0x0f, 0x84, 0, 0, 0, 0]), Some((Branch::Jump, 6)));
        assert_eq!(classify(&[0x0f, 0x05]), Some((Branch::FarCall, 2))); // syscall
        assert_eq!(classify(&[0xcd, 0x80]), Some((Branch::FarCall, 2))); // int $0x80
        assert_eq!(classify(&[0x48, 0x0f, 0x07]), Some((Branch::FarRet, 3))); // sysretq
        assert_eq!(classify(&[0x48, 0xcf]), Some((Branch::FarRet, 2))); // iretq
        assert_eq!(classify(&[0x90]), Some((Branch::Other, 1)));
        assert_eq!(classify(&[0xe8, 0]), None);
    }

    #[test]
    fn short_jumps_take_a_rel8() {
        assert_eq!(classify(&[0xeb, 0x10]), Some((Branch::Jump, 2))); // jmp
        assert_eq!(classify(&[0x70, 0x10]), Some((Branch::Jump, 2))); // jo
        assert_eq!(classify(&[0x7f, 0x10]), Some((Branch::Jump, 2))); // jg
    }

    #[test]
    fn near_jumps_take_a_rel32() {
        assert_eq!(classify(&[0xe9, 0, 0, 0, 0]), Some((Branch::Jump, 5))); // jmp
        assert_eq!(classify(&[0x0f, 0x80, 0, 0, 0, 0]), Some((Branch::Jump, 6))); // jo
        assert_eq!(classify(&[0x0f, 0x8f, 0, 0, 0, 0]), Some((Branch::Jump, 6)));
        // jg
    }

    #[test]
    fn loop_and_jrcxz_are_short_jumps() {
        for op in [0xe0, 0xe1, 0xe2, 0xe3] {
            assert_eq!(classify(&[op, 0xfe]), Some((Branch::Jump, 2)), "{op:#x}");
        }
    }

    #[test]
    fn indirect_jump_length_covers_modrm_sib_and_displacement() {
        // jmp *0x8(%rax,%rcx,8)
        assert_eq!(classify(&[0xff, 0x64, 0xc8, 0x08]), Some((Branch::Jump, 4)));
        // jmp *0x100(%rbx)
        assert_eq!(classify(&[0xff, 0xa3, 0, 1, 0, 0]), Some((Branch::Jump, 6)));
        // jmp *0x12345678(%rip)
        assert_eq!(
            classify(&[0xff, 0x25, 0x78, 0x56, 0x34, 0x12]),
            Some((Branch::Jump, 6))
        );
        // jmp *(%r12)
        assert_eq!(classify(&[0x41, 0xff, 0x24, 0x24]), Some((Branch::Jump, 4)));
    }

    #[test]
    fn indirect_call_length_covers_sib_and_disp32() {
        // call *0x100(%rsp,%rax,1)
        assert_eq!(
            classify(&[0xff, 0x94, 0x04, 0, 1, 0, 0]),
            Some((Branch::Call, 7))
        );
    }

    #[test]
    fn sib_base_rbp_with_mod_01_takes_a_disp8() {
        // call *0x8(%rbp) through a SIB byte: base rbp means disp32 only with mod=00.
        assert_eq!(classify(&[0xff, 0x54, 0x25, 0x08]), Some((Branch::Call, 4)));
    }

    #[test]
    fn other_ff_forms_are_not_branches() {
        let kind = |code: &[u8]| classify(code).map(|(kind, _)| kind);
        assert_eq!(kind(&[0xff, 0xc0]), Some(Branch::Other)); // inc %eax
        assert_eq!(kind(&[0xff, 0xc8]), Some(Branch::Other)); // dec %eax
        assert_eq!(kind(&[0xff, 0x30]), Some(Branch::Other)); // push (%rax)
    }

    #[test]
    fn far_jump_through_memory_is_a_jump() {
        // ljmp *(%rax)
        assert_eq!(classify(&[0xff, 0x28]), Some((Branch::Jump, 2)));
    }

    #[test]
    fn far_call_through_memory_is_a_far_call() {
        // lcall *(%rax)
        assert_eq!(classify(&[0xff, 0x18]), Some((Branch::FarCall, 2)));
    }

    #[test]
    fn prefixes_count_towards_the_length() {
        // bnd call
        assert_eq!(classify(&[0xf2, 0xe8, 0, 0, 0, 0]), Some((Branch::Call, 6)));
        // bnd ret
        assert_eq!(classify(&[0xf2, 0xc3]), Some((Branch::Ret, 2)));
        // je with a branch-not-taken hint
        assert_eq!(classify(&[0x2e, 0x74, 0x10]), Some((Branch::Jump, 3)));
        // rex.W jmp *%rax
        assert_eq!(classify(&[0x48, 0xff, 0xe0]), Some((Branch::Jump, 3)));
        // nopw 0x0(%rax,%rax,1)
        assert_eq!(
            classify(&[0x66, 0x0f, 0x1f, 0x44, 0, 0]).map(|(kind, _)| kind),
            Some(Branch::Other)
        );
    }

    #[test]
    fn truncated_instructions_give_none() {
        for code in [
            &[][..],
            &[0x66],
            &[0x48],
            &[0x0f],
            &[0xeb],
            &[0xe9, 0, 0, 0],
            &[0x0f, 0x84, 0, 0, 0],
            &[0xc2, 8],
            &[0xff],
            &[0xff, 0x14],
            &[0xff, 0x15, 0, 0],
        ] {
            assert_eq!(classify(code), None, "{code:02x?}");
        }
    }

    #[test]
    fn instructions_longer_than_15_bytes_are_rejected() {
        let mut code = vec![0x66; 14];
        code.push(0xc3);
        assert_eq!(classify(&code), Some((Branch::Ret, 15)));
        code.insert(0, 0x66);
        assert_eq!(classify(&code), None);
    }
}
