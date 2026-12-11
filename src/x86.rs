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
    /// Into the kernel: syscall, sysenter, int n, int3; returns to `ip + len`.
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
                3..=5 => Branch::Jump,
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
}
