//! ZeroMCP v2.0 Gate G1 Registry Pinning, SemVer 2.0.0 & 6-Tier AccessMode Parity
//! Zero new Cargo dependencies (pure Rust std + existing serde_json).

use std::collections::HashSet;

use serde_json::Value;

const SAFE_INT_MAX: u64 = (1_u64 << 53) - 1;
const MAX_JSON_DEPTH: usize = 64;
const MAX_JSON_NODES: usize = 100_000;
const MAX_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_JSON_NUMBER_LEN: usize = 1024;

pub fn is_valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    Unclassified,
    VerifiedRead,
    SensitiveRead,
    Mutating,
    ExternalEffect,
    Privileged,
}

impl AccessMode {
    pub fn from_admin_str(s: Option<&str>) -> Self {
        let trimmed = match s {
            Some(v) if v.is_ascii() => v.trim_matches(' '),
            _ => return Self::Unclassified,
        };
        match trimmed.to_ascii_uppercase().as_str() {
            "VERIFIED_READ" => Self::VerifiedRead,
            "SENSITIVE_READ" => Self::SensitiveRead,
            "MUTATING" => Self::Mutating,
            "EXTERNAL_EFFECT" => Self::ExternalEffect,
            "PRIVILEGED" => Self::Privileged,
            _ => Self::Unclassified,
        }
    }

    pub fn is_denied_by_default(&self) -> bool {
        matches!(self, Self::Unclassified)
    }
}

fn is_valid_numeric_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

fn is_valid_alnum_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Complete SemVer 2.0.0 validation including prerelease & build metadata (Secs 9-10).
pub fn validate_semver(version: &str) -> bool {
    let (without_build, build_opt) = match version.split_once('+') {
        Some((a, b)) => {
            if b.contains('+') || b.is_empty() {
                return false;
            }
            (a, Some(b))
        }
        None => (version, None),
    };
    let (core, pre_opt) = match without_build.split_once('-') {
        Some((a, b)) => {
            if b.is_empty() {
                return false;
            }
            (a, Some(b))
        }
        None => (without_build, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 || !parts.iter().all(|p| is_valid_numeric_ident(p)) {
        return false;
    }
    if let Some(pre) = pre_opt {
        for ident in pre.split('.') {
            if ident.is_empty() || !is_valid_alnum_ident(ident) {
                return false;
            }
            if ident.bytes().all(|b| b.is_ascii_digit()) && !is_valid_numeric_ident(ident) {
                return false; // Reject prerelease leading zero like 1.0.0-01
            }
        }
    }
    if let Some(build) = build_opt {
        for ident in build.split('.') {
            if !is_valid_alnum_ident(ident) {
                return false;
            }
        }
    }
    true
}

/// Minimal FIPS 180-4 SHA-256 (zero external crate dependency for zeromcp-rs).
pub fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    h.iter().flat_map(|v| v.to_be_bytes()).map(|b| format!("{:02x}", b)).collect()
}

#[derive(Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self { limbs: Vec::new() }
        } else if v <= u32::MAX as u64 {
            Self { limbs: vec![v as u32] }
        } else {
            Self { limbs: vec![v as u32, (v >> 32) as u32] }
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn shl_bits(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; self.limbs.len() + word_shift + usize::from(bit_shift != 0)];
        if bit_shift == 0 {
            out[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u64;
            for (i, &w) in self.limbs.iter().enumerate() {
                let v = ((w as u64) << bit_shift) | carry;
                out[i + word_shift] = v as u32;
                carry = v >> 32;
            }
            if carry != 0 {
                out[self.limbs.len() + word_shift] = carry as u32;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul_small(&mut self, m: u32) {
        if self.is_zero() || m == 1 {
            return;
        }
        if m == 0 {
            self.limbs.clear();
            return;
        }
        let mut carry = 0u64;
        for w in &mut self.limbs {
            let prod = (*w as u64) * (m as u64) + carry;
            *w = prod as u32;
            carry = prod >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn mul_pow10(&mut self, exp: u32) {
        let mut rem = exp;
        while rem >= 9 {
            self.mul_small(1_000_000_000);
            rem -= 9;
        }
        if rem > 0 {
            self.mul_small(10u32.pow(rem));
        }
    }

    fn add(&self, other: &Self) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u64;
        for i in 0..len {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u64;
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        Self { limbs: out }
    }

    fn sub_in_place(&mut self, other: &Self) {
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        self.trim();
    }

    fn cmp_mag(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match self.limbs.len().cmp(&other.limbs.len()) {
            Ordering::Equal => {
                for i in (0..self.limbs.len()).rev() {
                    let c = self.limbs[i].cmp(&other.limbs[i]);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                Ordering::Equal
            }
            ord => ord,
        }
    }
}

fn dragon4_shortest_digits(val: f64) -> (String, i32) {
    use std::cmp::Ordering;
    let bits = val.to_bits();
    let raw_exp = ((bits >> 52) & 0x7ff) as i32;
    let raw_mant = bits & ((1u64 << 52) - 1);

    let (mant, exp, has_unequal_margins) = if raw_exp == 0 {
        (raw_mant, 1 - 1023 - 52, false)
    } else {
        ((1u64 << 52) | raw_mant, raw_exp - 1023 - 52, raw_mant == 0 && raw_exp > 1)
    };
    let accept_bounds = (mant & 1) == 0;

    let (mut r, mut s, mut mp, mut mm) = if exp >= 0 {
        let e = exp as usize;
        if has_unequal_margins {
            (
                BigUint::from_u64(mant).shl_bits(e + 2),
                BigUint::from_u64(4),
                BigUint::from_u64(1).shl_bits(e + 1),
                BigUint::from_u64(1).shl_bits(e),
            )
        } else {
            (
                BigUint::from_u64(mant).shl_bits(e + 1),
                BigUint::from_u64(2),
                BigUint::from_u64(1).shl_bits(e),
                BigUint::from_u64(1).shl_bits(e),
            )
        }
    } else {
        let ne = (-exp) as usize;
        if has_unequal_margins {
            (
                BigUint::from_u64(mant).shl_bits(2),
                BigUint::from_u64(4).shl_bits(ne),
                BigUint::from_u64(2),
                BigUint::from_u64(1),
            )
        } else {
            (
                BigUint::from_u64(mant).shl_bits(1),
                BigUint::from_u64(2).shl_bits(ne),
                BigUint::from_u64(1),
                BigUint::from_u64(1),
            )
        }
    };

    let bin_exp = if raw_exp == 0 {
        let lz = raw_mant.leading_zeros() as i32;
        1 - 1023 - (lz - 11)
    } else {
        raw_exp - 1023
    };
    let mut k = ((bin_exp as f64) * 0.3010299956639812_f64).floor() as i32;
    if k >= 0 {
        s.mul_pow10(k as u32);
    } else {
        let pk = (-k) as u32;
        r.mul_pow10(pk);
        mp.mul_pow10(pk);
        mm.mul_pow10(pk);
    }

    loop {
        let r_hi = r.add(&mp);
        let ord = r_hi.cmp_mag(&s);
        let too_big = if accept_bounds { ord != Ordering::Less } else { ord == Ordering::Greater };
        if too_big {
            s.mul_small(10);
            k += 1;
        } else {
            break;
        }
    }
    loop {
        let mut r_hi10 = r.add(&mp);
        r_hi10.mul_small(10);
        let ord = r_hi10.cmp_mag(&s);
        let too_small = if accept_bounds { ord == Ordering::Less } else { ord != Ordering::Greater };
        if too_small {
            r.mul_small(10);
            mp.mul_small(10);
            mm.mul_small(10);
            k -= 1;
        } else {
            break;
        }
    }

    let mut digits = String::with_capacity(20);
    loop {
        r.mul_small(10);
        mp.mul_small(10);
        mm.mul_small(10);

        let mut d: u8 = 0;
        while r.cmp_mag(&s) != Ordering::Less {
            r.sub_in_place(&s);
            d += 1;
        }

        let low_ord = r.cmp_mag(&mm);
        let low = if accept_bounds { low_ord != Ordering::Greater } else { low_ord == Ordering::Less };
        let hi_ord = r.add(&mp).cmp_mag(&s);
        let high = if accept_bounds { hi_ord != Ordering::Less } else { hi_ord == Ordering::Greater };

        if !low && !high {
            digits.push((b'0' + d) as char);
        } else if low && !high {
            digits.push((b'0' + d) as char);
            break;
        } else if !low && high {
            digits.push((b'0' + d + 1) as char);
            break;
        } else {
            let two_r = r.shl_bits(1);
            let chosen = match two_r.cmp_mag(&s) {
                Ordering::Less => d,
                Ordering::Greater => d + 1,
                Ordering::Equal => if d % 2 == 0 { d } else { d + 1 },
            };
            digits.push((b'0' + chosen) as char);
            break;
        }
    }
    (digits, k)
}

fn format_jcs_float(val: f64) -> Result<String, &'static str> {
    if !val.is_finite() {
        return Err("INVALID_JSON_NON_FINITE");
    }
    if val == 0.0 {
        return Ok("0".to_string());
    }
    let sign = if val < 0.0 { "-" } else { "" };
    let (digits_raw, n) = dragon4_shortest_digits(val.abs());
    let digits = digits_raw.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;
    if k <= n && n <= 21 {
        Ok(format!("{}{}{}", sign, digits, "0".repeat((n - k) as usize)))
    } else if 0 < n && n <= 21 {
        let split = n as usize;
        Ok(format!("{}{}.{}", sign, &digits[..split], &digits[split..]))
    } else if -6 < n && n <= 0 {
        Ok(format!("{}0.{}{}", sign, "0".repeat((-n) as usize), digits))
    } else {
        let e_val = n - 1;
        let e_str = if e_val >= 0 { format!("e+{}", e_val) } else { format!("e{}", e_val) };
        if k == 1 {
            Ok(format!("{}{}{}", sign, digits, e_str))
        } else {
            Ok(format!("{}{}.{}{}", sign, &digits[..1], &digits[1..], e_str))
        }
    }
}

pub fn jcs_dumps(v: &Value) -> Result<String, &'static str> {
    let mut nodes = 0usize;
    jcs_dumps_depth(v, 0, &mut nodes)
}

fn jcs_dumps_depth(v: &Value, depth: usize, nodes: &mut usize) -> Result<String, &'static str> {
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err("INVALID_JSON");
    }
    match v {
        Value::Null => Ok("null".to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > SAFE_INT_MAX {
                    return Err("INVALID_JSON_UNSAFE_INTEGER");
                }
                Ok(i.to_string())
            } else if let Some(u) = n.as_u64() {
                if u > SAFE_INT_MAX {
                    return Err("INVALID_JSON_UNSAFE_INTEGER");
                }
                Ok(u.to_string())
            } else if let Some(f) = n.as_f64() {
                format_jcs_float(f)
            } else {
                Err("INVALID_JSON_UNSAFE_INTEGER")
            }
        }
        Value::String(s) => Ok(serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())),
        Value::Array(arr) => {
            if depth >= MAX_JSON_DEPTH {
                return Err("INVALID_JSON");
            }
            if arr.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err("INVALID_JSON");
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(jcs_dumps_depth(item, depth + 1, nodes)?);
            }
            Ok(format!("[{}]", out.join(",")))
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                return Err("INVALID_JSON");
            }
            if map.len() > MAX_JSON_NODES.saturating_sub(*nodes) {
                return Err("INVALID_JSON");
            }
            let mut items: Vec<(Vec<u16>, &String, &Value)> = map
                .iter()
                .map(|(k, val)| (k.encode_utf16().collect::<Vec<u16>>(), k, val))
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Vec::with_capacity(items.len());
            for (_, k, val) in items {
                out.push(format!("{}:{}", serde_json::to_string(k).unwrap(), jcs_dumps_depth(val, depth + 1, nodes)?));
            }
            Ok(format!("{{{}}}", out.join(",")))
        }
    }
}

pub fn metadata_pin_sha256(name: &str, version: &str, description: &str, input_schema: &Value) -> Result<String, &'static str> {
    if !is_valid_tool_name(name) || !validate_semver(version) || !input_schema.is_object() {
        return Err("INVALID_JSON");
    }
    // Wrapper adds 4 nodes: root + description + name + version; input_schema starts as node 5 at depth 1.
    let mut nodes = 4usize;
    let schema_jcs = jcs_dumps_depth(input_schema, 1, &mut nodes)?;
    let canonical = format!(
        "{{\"description\":{},\"input_schema\":{},\"name\":{},\"version\":{}}}",
        serde_json::to_string(description).map_err(|_| "INVALID_JSON")?,
        schema_jcs,
        serde_json::to_string(name).map_err(|_| "INVALID_JSON")?,
        serde_json::to_string(version).map_err(|_| "INVALID_JSON")?,
    );
    Ok(sha256_hex(canonical.as_bytes()))
}

// ---------------------------------------------------------------------------
// Strict Raw-JSON Parser & JCS Serializer (No serde_json::Value lossiness)
// ---------------------------------------------------------------------------
enum StrictJson {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<StrictJson>),
    Obj(Vec<(String, StrictJson)>),
}

struct StrictParser<'a> {
    src: &'a [u8],
    pos: usize,
    nodes: usize,
}

impl<'a> StrictParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { src: input.as_bytes(), pos: 0, nodes: 0 }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }
    fn parse(&mut self) -> Result<StrictJson, &'static str> {
        if self.src.len() > MAX_JSON_BYTES {
            return Err("INVALID_JSON");
        }
        self.skip_ws();
        let v = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.src.len() {
            return Err("INVALID_JSON");
        }
        Ok(v)
    }
    fn parse_value(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        self.nodes += 1;
        if self.nodes > MAX_JSON_NODES {
            return Err("INVALID_JSON");
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(StrictJson::Str),
            Some(b't') => self.expect_lit(b"true", StrictJson::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", StrictJson::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", StrictJson::Null),
            Some(b'N') if self.src[self.pos..].starts_with(b"NaN") => Err("INVALID_JSON_NON_FINITE"),
            Some(b'I') if self.src[self.pos..].starts_with(b"Infinity") => Err("INVALID_JSON_NON_FINITE"),
            Some(b'-') if self.src[self.pos..].starts_with(b"-Infinity") => Err("INVALID_JSON_NON_FINITE"),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err("INVALID_JSON"),
        }
    }
    fn expect_lit(&mut self, lit: &[u8], out: StrictJson) -> Result<StrictJson, &'static str> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err("INVALID_JSON")
        }
    }
    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.src.len() {
            return Err("INVALID_JSON_LONE_SURROGATE");
        }
        let mut val = 0u16;
        for &b in &self.src[self.pos..self.pos + 4] {
            let n = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("INVALID_JSON_LONE_SURROGATE"),
            };
            val = (val << 4) | n;
        }
        self.pos += 4;
        Ok(val)
    }
    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("INVALID_JSON");
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or("INVALID_JSON")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            if self.pos + 2 > self.src.len() || self.src[self.pos] != b'\\' || self.src[self.pos + 1] != b'u' {
                                return Err("INVALID_JSON_LONE_SURROGATE");
                            }
                            self.pos += 2;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err("INVALID_JSON_LONE_SURROGATE");
                            }
                            let cp = 0x10000 + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                            out.push(char::from_u32(cp).ok_or("INVALID_JSON_LONE_SURROGATE")?);
                        } else if (0xDC00..=0xDFFF).contains(&hi) {
                            return Err("INVALID_JSON_LONE_SURROGATE");
                        } else {
                            out.push(char::from_u32(hi as u32).ok_or("INVALID_JSON_LONE_SURROGATE")?);
                        }
                    }
                    _ => return Err("INVALID_JSON"),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let width = if (b & 0xE0) == 0xC0 { 2 } else if (b & 0xF0) == 0xE0 { 3 } else if (b & 0xF8) == 0xF0 { 4 } else { return Err("INVALID_JSON"); };
                if self.pos + width > self.src.len() {
                    return Err("INVALID_JSON");
                }
                let s = std::str::from_utf8(&self.src[self.pos..self.pos + width]).map_err(|_| "INVALID_JSON")?;
                out.push_str(s);
                self.pos += width;
            }
        }
        Err("INVALID_JSON")
    }
    fn parse_number(&mut self) -> Result<StrictJson, &'static str> {
        let start = self.pos;
        let mut is_float = false;
        if self.peek() == Some(b'-') { self.pos += 1; }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) { return Err("INVALID_JSON"); }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            }
            _ => return Err("INVALID_JSON"),
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let fs = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            if self.pos == fs { return Err("INVALID_JSON"); }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) { self.pos += 1; }
            let es = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
            if self.pos == es { return Err("INVALID_JSON"); }
        }
        if self.pos - start > MAX_JSON_NUMBER_LEN {
            return Err("INVALID_JSON");
        }
        let tok = std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| "INVALID_JSON")?;
        if is_float {
            let f: f64 = tok.parse().map_err(|_| "INVALID_JSON")?;
            if !f.is_finite() { return Err("INVALID_JSON_NON_FINITE"); }
            Ok(StrictJson::Float(f))
        } else {
            let n: i128 = tok.parse().map_err(|_| "INVALID_JSON_UNSAFE_INTEGER")?;
            if n.unsigned_abs() > SAFE_INT_MAX as u128 { return Err("INVALID_JSON_UNSAFE_INTEGER"); }
            Ok(StrictJson::Int(n as i64))
        }
    }
    fn parse_array(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        if depth >= MAX_JSON_DEPTH { return Err("INVALID_JSON"); }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') { self.pos += 1; return Ok(StrictJson::Arr(items)); }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => { self.pos += 1; return Ok(StrictJson::Arr(items)); }
                _ => return Err("INVALID_JSON"),
            }
        }
    }
    fn parse_object(&mut self, depth: usize) -> Result<StrictJson, &'static str> {
        if depth >= MAX_JSON_DEPTH { return Err("INVALID_JSON"); }
        self.pos += 1;
        let mut pairs = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') { self.pos += 1; return Ok(StrictJson::Obj(pairs)); }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') { return Err("INVALID_JSON"); }
            let k = self.parse_string()?;
            if !seen.insert(k.clone()) { return Err("INVALID_JSON_DUPLICATE_KEY"); }
            self.skip_ws();
            if self.peek() != Some(b':') { return Err("INVALID_JSON"); }
            self.pos += 1;
            let v = self.parse_value(depth + 1)?;
            pairs.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => { self.pos += 1; return Ok(StrictJson::Obj(pairs)); }
                _ => return Err("INVALID_JSON"),
            }
        }
    }
}

fn jcs_dumps_strict_depth(v: &StrictJson, depth: usize, nodes: &mut usize) -> Result<String, &'static str> {
    *nodes += 1;
    if *nodes > MAX_JSON_NODES {
        return Err("INVALID_JSON");
    }
    match v {
        StrictJson::Null => Ok("null".to_string()),
        StrictJson::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        StrictJson::Int(i) => {
            if i.unsigned_abs() > SAFE_INT_MAX { return Err("INVALID_JSON_UNSAFE_INTEGER"); }
            Ok(i.to_string())
        }
        StrictJson::Float(f) => format_jcs_float(*f),
        StrictJson::Str(s) => Ok(serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())),
        StrictJson::Arr(items) => {
            if depth >= MAX_JSON_DEPTH { return Err("INVALID_JSON"); }
            if items.len() > MAX_JSON_NODES.saturating_sub(*nodes) { return Err("INVALID_JSON"); }
            let mut out = Vec::with_capacity(items.len());
            for item in items { out.push(jcs_dumps_strict_depth(item, depth + 1, nodes)?); }
            Ok(format!("[{}]", out.join(",")))
        }
        StrictJson::Obj(pairs) => {
            if depth >= MAX_JSON_DEPTH { return Err("INVALID_JSON"); }
            if pairs.len() > MAX_JSON_NODES.saturating_sub(*nodes) { return Err("INVALID_JSON"); }
            let mut seen = HashSet::with_capacity(pairs.len());
            for (k, _) in pairs {
                if !seen.insert(k.as_str()) { return Err("INVALID_JSON_DUPLICATE_KEY"); }
            }
            let mut sorted: Vec<(Vec<u16>, &String, &StrictJson)> = pairs
                .iter()
                .map(|(k, val)| (k.encode_utf16().collect::<Vec<u16>>(), k, val))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = Vec::with_capacity(sorted.len());
            for (_, k, val) in sorted {
                out.push(format!("{}:{}", serde_json::to_string(k).unwrap(), jcs_dumps_strict_depth(val, depth + 1, nodes)?));
            }
            Ok(format!("{{{}}}", out.join(",")))
        }
    }
}

pub fn jcs_dumps_raw(raw_json: &str) -> Result<String, &'static str> {
    let parsed = StrictParser::new(raw_json).parse()?;
    let mut nodes = 0usize;
    jcs_dumps_strict_depth(&parsed, 0, &mut nodes)
}

pub fn metadata_pin_sha256_raw(name: &str, version: &str, description: &str, raw_input_schema_json: &str) -> Result<String, &'static str> {
    if !is_valid_tool_name(name) || !validate_semver(version) {
        return Err("INVALID_JSON");
    }
    let schema = StrictParser::new(raw_input_schema_json).parse()?;
    if !matches!(schema, StrictJson::Obj(_)) {
        return Err("INVALID_JSON");
    }
    let mut nodes = 4usize;
    let schema_jcs = jcs_dumps_strict_depth(&schema, 1, &mut nodes)?;
    let canonical = format!(
        "{{\"description\":{},\"input_schema\":{},\"name\":{},\"version\":{}}}",
        serde_json::to_string(description).map_err(|_| "INVALID_JSON")?,
        schema_jcs,
        serde_json::to_string(name).map_err(|_| "INVALID_JSON")?,
        serde_json::to_string(version).map_err(|_| "INVALID_JSON")?,
    );
    Ok(sha256_hex(canonical.as_bytes()))
}

fn is_valid_sha256_hex_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn verify_lock_pin(expected_sha256: &str, actual_sha256: &str) -> Result<(), &'static str> {
    if !is_valid_sha256_hex_lower(expected_sha256) || !is_valid_sha256_hex_lower(actual_sha256) {
        return Err("TOOL_DRIFT_DENIED");
    }
    let mut diff = 0u8;
    for (a, b) in expected_sha256.bytes().zip(actual_sha256.bytes()) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err("TOOL_DRIFT_DENIED")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::path::PathBuf;

    fn load_vectors_path() -> PathBuf {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            manifest_dir.join("../../../tests/conformance_vectors/v2_core_vectors.json"),
            manifest_dir.join("../../EcosystemConvergenceSuite/tests/conformance_vectors/v2_core_vectors.json"),
            manifest_dir.join("tests/v2_core_vectors.json"),
        ];
        candidates
            .into_iter()
            .find(|p| p.exists())
            .expect("v2_core_vectors.json not found")
    }

    #[test]
    fn test_snowflake_registry_pin_matches_shared_vector() {
        let path = load_vectors_path();
        let raw = fs::read_to_string(path).expect("read v2_core_vectors.json");
        let v: Value = serde_json::from_str(&raw).unwrap();
        let pin = &v["tool_registry_and_access_mode"]["pinning_case"];
        let m = &pin["metadata"];
        let got = metadata_pin_sha256(
            m["name"].as_str().unwrap(),
            m["version"].as_str().unwrap(),
            m["description"].as_str().unwrap(),
            &m["input_schema"],
        )
        .unwrap();
        assert_eq!(got, pin["expected_metadata_sha256"].as_str().unwrap());
        assert_eq!(verify_lock_pin(&got, &got), Ok(()));
        assert_eq!(verify_lock_pin(&got, &"0".repeat(64)), Err("TOOL_DRIFT_DENIED"));
        assert_eq!(verify_lock_pin("", ""), Err("TOOL_DRIFT_DENIED"));
        assert_eq!(verify_lock_pin(&got.to_ascii_uppercase(), &got.to_ascii_uppercase()), Err("TOOL_DRIFT_DENIED"));
        let mut deep64 = json!(0);
        for _ in 0..64 {
            deep64 = json!([deep64]);
        }
        assert!(jcs_dumps(&deep64).is_ok());
        let mut deep65_empty = json!([]);
        for _ in 0..64 {
            deep65_empty = json!([deep65_empty]);
        }
        assert_eq!(jcs_dumps(&deep65_empty), Err("INVALID_JSON"));
    }

    #[test]
    fn test_jcs_float_and_unsafe_int() {
        assert_eq!(jcs_dumps(&json!(1.0)).unwrap(), "1");
        assert_eq!(jcs_dumps(&json!(1.0000000000000001e18)).unwrap(), "1000000000000000100");
        assert_eq!(format_jcs_float(f64::from_bits(0x43143ff3c1cb0959)).unwrap(), "1424953923781206.2");
        assert_eq!(format_jcs_float(f64::from_bits(0x0000000000000001)).unwrap(), "5e-324");
        assert_eq!(format_jcs_float(f64::from_bits(0x7fefffffffffffff)).unwrap(), "1.7976931348623157e+308");
        assert_eq!(format_jcs_float(1e-6).unwrap(), "0.000001");
        assert_eq!(format_jcs_float(1e-7).unwrap(), "1e-7");
        assert_eq!(format_jcs_float(1e20).unwrap(), "100000000000000000000");
        assert_eq!(format_jcs_float(1e21).unwrap(), "1e+21");
        assert_eq!(format_jcs_float(-0.0).unwrap(), "0");
        assert_eq!(jcs_dumps_raw(r#"{"n":18446744073709551616}"#), Err("INVALID_JSON_UNSAFE_INTEGER"));
        assert_eq!(jcs_dumps_raw(r#"{"n":18446744073709551617}"#), Err("INVALID_JSON_UNSAFE_INTEGER"));
        assert_eq!(jcs_dumps_raw(r#"{"a":1,"\u0061":2}"#), Err("INVALID_JSON_DUPLICATE_KEY"));
        assert_eq!(jcs_dumps_raw(r#"{"s":"\uD800"}"#), Err("INVALID_JSON_LONE_SURROGATE"));
        assert_eq!(jcs_dumps_raw(r#"{"n":1.0000000000000001e+18}"#).unwrap(), r#"{"n":1000000000000000100}"#);
        assert_eq!(metadata_pin_sha256_raw("sf.q", "1.0.0", "d", r#"{"n":18446744073709551616}"#), Err("INVALID_JSON_UNSAFE_INTEGER"));
        assert_eq!(metadata_pin_sha256_raw("sf@bad", "1.0.0", "d", r#"{"type":"object"}"#), Err("INVALID_JSON"));
        assert_eq!(metadata_pin_sha256_raw("sf.q", "1.0.0", "d", r#"[]"#), Err("INVALID_JSON"));
        assert_eq!(metadata_pin_sha256_raw("sf.q", "1.0.0", "d", r#"null"#), Err("INVALID_JSON"));
        assert_eq!(metadata_pin_sha256("sf.q", "1.0.0", "d", &json!("schema")), Err("INVALID_JSON"));
        assert!(metadata_pin_sha256_raw("sf.q", "1.0.0", "d", r#"{"type":"object"}"#).is_ok());
        // Exact MAX_JSON_NODES = 100_000 boundary on wrapped metadata pin (5 wrapper nodes + schema entries)
        let ok_schema_raw = format!(
            "{{{}}}",
            (0..99_995).map(|i| format!("\"p{}\":0", i)).collect::<Vec<_>>().join(",")
        );
        let over_schema_raw = format!(
            "{{{}}}",
            (0..99_996).map(|i| format!("\"p{}\":0", i)).collect::<Vec<_>>().join(",")
        );
        assert!(metadata_pin_sha256_raw("sf.pin", "1.0.0", "d", &ok_schema_raw).is_ok());
        assert_eq!(metadata_pin_sha256_raw("sf.pin", "1.0.0", "d", &over_schema_raw), Err("INVALID_JSON"));
        let ok_schema_val: Value = serde_json::from_str(&ok_schema_raw).unwrap();
        let over_schema_val: Value = serde_json::from_str(&over_schema_raw).unwrap();
        assert!(metadata_pin_sha256("sf.pin", "1.0.0", "d", &ok_schema_val).is_ok());
        assert_eq!(metadata_pin_sha256("sf.pin", "1.0.0", "d", &over_schema_val), Err("INVALID_JSON"));
        // MAX_JSON_BYTES paired accept/reject boundary, lexical number limit, & depth-64 schema inside wrapper
        let exact_bytes_json = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 2));
        assert!(jcs_dumps_raw(&exact_bytes_json).is_ok());
        let oversized_json = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES - 1));
        assert_eq!(jcs_dumps_raw(&oversized_json), Err("INVALID_JSON"));
        let huge_exp_float = format!("{{\"n\":0.{}1e+1030}}", "0".repeat(1025));
        assert_eq!(jcs_dumps_raw(&huge_exp_float), Err("INVALID_JSON"));
        let mut deep64_obj = json!({});
        for _ in 0..63 {
            deep64_obj = json!({"a": deep64_obj});
        }
        assert_eq!(metadata_pin_sha256("sf.deep", "1.0.0", "d", &deep64_obj), Err("INVALID_JSON"));
        assert_eq!(jcs_dumps(&json!(9007199254740992_i64)), Err("INVALID_JSON_UNSAFE_INTEGER"));
        // Verify shared pinning_reject_cases from v2_core_vectors.json
        let path = load_vectors_path();
        let v: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        for rc in v["tool_registry_and_access_mode"]["pinning_reject_cases"].as_array().unwrap() {
            let id = rc["id"].as_str().unwrap();
            let desc = match rc["description"].as_str() {
                Some(s) => s,
                None => continue, // Rust API statically types description: &str
            };
            let name = rc["name"].as_str().unwrap();
            let ver = rc["version"].as_str().unwrap();
            let schema = &rc["input_schema"];
            assert!(metadata_pin_sha256(name, ver, desc, schema).is_err(), "expected err on {}", id);
            let raw_schema = serde_json::to_string(schema).unwrap();
            assert!(metadata_pin_sha256_raw(name, ver, desc, &raw_schema).is_err(), "expected raw err on {}", id);
        }
    }

    #[test]
    fn test_semver_and_default_unclassified_deny() {
        assert!(validate_semver("1.0.0"));
        assert!(validate_semver("2.1.3-rc.1+build.42"));
        assert!(!validate_semver("01.0.0"));
        assert!(!validate_semver("1.0"));
        assert!(!validate_semver("1.0.0-01"));
        assert!(!validate_semver("1.0.0+"));
        assert_eq!(AccessMode::from_admin_str(None), AccessMode::Unclassified);
        assert!(AccessMode::from_admin_str(Some("bogus")).is_denied_by_default());
        assert!(!AccessMode::from_admin_str(Some("VERIFIED_READ")).is_denied_by_default());
        assert_eq!(AccessMode::from_admin_str(Some(" VERIFIED_READ ")), AccessMode::VerifiedRead);
        assert_eq!(AccessMode::from_admin_str(Some("\tVERIFIED_READ")), AccessMode::Unclassified);
        assert_eq!(AccessMode::from_admin_str(Some("VERIFIED_READ\n")), AccessMode::Unclassified);
        assert_eq!(AccessMode::from_admin_str(Some("\u{00a0}VERIFIED_READ")), AccessMode::Unclassified);
    }
}
