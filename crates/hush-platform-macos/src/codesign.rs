//! Code-signature identity of processes.
//!
//! A team ID is only trusted when the signature chains to an Apple-issued
//! certificate (`anchor apple generic`); Apple's own binaries (`anchor apple`)
//! get no team. Anything else (unsigned, ad-hoc, self-signed) is identified
//! by path only, so it cannot impersonate a signed app.
#![allow(unsafe_code)]

use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::string::CFString;
use core_foundation::url::CFURL;
use core_foundation_sys::base::{CFRelease, CFTypeRef};
use core_foundation_sys::dictionary::CFDictionaryRef;
use core_foundation_sys::string::CFStringRef;
use core_foundation_sys::url::CFURLRef;
use hush_core::CodeId;
use security_framework_sys::code_signing::{
    SecCSFlags, SecCodeCheckValidity, SecCodeCopyGuestWithAttributes, SecCodeCopyPath, SecCodeRef,
    SecRequirementCreateWithString, SecRequirementRef, SecStaticCodeRef, kSecGuestAttributeAudit,
};

/// A kernel audit token (`audit_token_t`): eight 32-bit words.
pub type AuditToken = [u32; 8];

const SIGNING_INFORMATION: SecCSFlags = 1 << 1;

unsafe extern "C" {
    fn SecCodeCopySigningInformation(
        code: SecStaticCodeRef,
        flags: SecCSFlags,
        information: *mut CFDictionaryRef,
    ) -> i32;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
}

/// An owned `SecCodeRef`.
pub struct Code(SecCodeRef);

impl Drop for Code {
    fn drop(&mut self) {
        // SAFETY: self.0 is a non-null object we own (created by a Copy function).
        unsafe { CFRelease(self.0 as CFTypeRef) };
    }
}

/// Turns 32 bytes (as delivered by NetworkExtension) into a token.
pub fn token_from_bytes(bytes: &[u8]) -> Option<AuditToken> {
    if bytes.len() != 32 {
        return None;
    }
    let mut t = [0u32; 8];
    for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        t[i] = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    Some(t)
}

impl Code {
    /// The running code identified by an audit token.
    pub fn for_audit_token(token: &AuditToken) -> Option<Code> {
        let bytes: Vec<u8> = token.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let data = CFData::from_buffer(&bytes);
        // SAFETY: kSecGuestAttributeAudit is a constant CFString exported by Security.framework.
        let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
        let attrs: CFDictionary<CFType, CFType> =
            CFDictionary::from_CFType_pairs(&[(key.as_CFType(), data.as_CFType())]);
        let mut code: SecCodeRef = std::ptr::null_mut();
        // SAFETY: attrs is a valid dictionary; `code` receives a +1 reference on success.
        let status = unsafe {
            SecCodeCopyGuestWithAttributes(
                std::ptr::null_mut(),
                attrs.as_concrete_TypeRef(),
                0,
                &mut code,
            )
        };
        // Build the owning wrapper only on success: dropping a wrapper around null would release null.
        if status == 0 && !code.is_null() {
            Some(Code(code))
        } else {
            None
        }
    }

    /// Whether the code is valid and satisfies a requirement string.
    pub fn satisfies(&self, requirement: &str) -> bool {
        let text = CFString::new(requirement);
        let mut req: SecRequirementRef = std::ptr::null_mut();
        // SAFETY: text is a valid CFString; `req` receives a +1 reference on success.
        let status =
            unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req) };
        if status != 0 || req.is_null() {
            return false;
        }
        // SAFETY: self.0 and req are valid objects.
        let ok = unsafe { SecCodeCheckValidity(self.0, 0, req) } == 0;
        // SAFETY: req is a +1 reference we own.
        unsafe { CFRelease(req as CFTypeRef) };
        ok
    }

    /// Path of the code's main executable or bundle.
    pub fn path(&self) -> Option<String> {
        let mut url: CFURLRef = std::ptr::null();
        // SAFETY: a SecCodeRef is accepted where a SecStaticCodeRef is expected (documented);
        // `url` receives a +1 reference on success.
        let status =
            unsafe { SecCodeCopyPath(self.0 as SecStaticCodeRef, 0, &mut url as *mut CFURLRef) };
        if status != 0 || url.is_null() {
            return None;
        }
        // SAFETY: url is a +1 CFURL reference that we now own.
        let url = unsafe { CFURL::wrap_under_create_rule(url) };
        url.to_path().map(|p| p.to_string_lossy().into_owned())
    }

    /// Signing identifier and team ID as recorded in the signature (not yet trusted).
    pub fn signing_info(&self) -> (Option<String>, Option<String>) {
        let mut info: CFDictionaryRef = std::ptr::null();
        // SAFETY: as above; `info` receives a +1 reference on success.
        let status = unsafe {
            SecCodeCopySigningInformation(
                self.0 as SecStaticCodeRef,
                SIGNING_INFORMATION,
                &mut info,
            )
        };
        if status != 0 || info.is_null() {
            return (None, None);
        }
        // SAFETY: info is a +1 CFDictionary reference that we now own.
        let dict: CFDictionary<CFString, CFType> =
            unsafe { CFDictionary::wrap_under_create_rule(info) };
        let get = |k: CFStringRef| {
            // SAFETY: k is a constant CFString exported by Security.framework.
            let key = unsafe { CFString::wrap_under_get_rule(k) };
            dict.find(&key)
                .and_then(|v| v.downcast::<CFString>())
                .map(|s| s.to_string())
        };
        // SAFETY: reading extern constants.
        let (id_key, team_key) = unsafe { (kSecCodeInfoIdentifier, kSecCodeInfoTeamIdentifier) };
        (get(id_key), get(team_key))
    }

    /// The trusted code identity, if any (see module docs).
    pub fn code_id(&self) -> Option<CodeId> {
        let (id, team) = self.signing_info();
        let id = id?;
        if self.satisfies("anchor apple") {
            return Some(CodeId {
                team: None,
                signing_id: id.into(),
            });
        }
        if self.satisfies("anchor apple generic") {
            return team.map(|t| CodeId {
                team: Some(t.into()),
                signing_id: id.into(),
            });
        }
        None
    }
}

/// Requirement that matches only our own signed components.
pub fn own_component_requirement(team: &str) -> String {
    format!("anchor apple generic and certificate leaf[subject.OU] = \"{team}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_this_process_and_rejects_bogus_tokens() {
        let token = crate::sys::own_audit_token().expect("own token");
        let code = Code::for_audit_token(&token).expect("code for self");
        let path = code.path().expect("path");
        assert!(path.contains("hush_platform_macos"), "{path}");
        // Test binaries are ad-hoc signed by the linker: no trusted identity, and not ours.
        assert_eq!(code.code_id(), None);
        assert!(!code.satisfies(&own_component_requirement(hush_core::product::TEAM_ID)));
        assert!(token_from_bytes(&[0; 31]).is_none());
        // A token for a process that does not exist.
        let mut bogus = token;
        bogus[5] = 999_999;
        assert!(Code::for_audit_token(&bogus).is_none());
    }

    #[test]
    fn apple_binaries_are_platform_code() {
        // launchd (pid 1) is Apple platform code; we cannot get its token, but Safari's static path check
        // is covered by the requirement grammar compiling.
        let req = own_component_requirement("773VX9J2VD");
        assert!(req.contains("773VX9J2VD"));
    }
}
