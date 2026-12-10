//! The outward side: a bearer token presented to the far side (ADR-0019
//! clause 3, amendment 2026-12-04), in this module, which checks one
//! inward.
//!
//! In an HTTP `Authorization`, `Bearer <token>` (RFC 6750 section 2.1).
//! The token goes out as it is held, so it is held to RFC 6750's
//! `b64token` first: a token with a line break in it would end the header
//! and start another.

use authenticate::AuthenticateError;
use authenticate::mechanism;
use authenticate::present::{Channel, Exchange, Form, Frame, Identity, Once, Presenter, Said};
use xcore::{Mechanism, SecretKind};

/// HTTP's `Authorization: Bearer`.
pub const AUTHORIZATION: Form = Form::new(Frame::Authorization, "Bearer");

/// The bearer token a Party's `bearer` identity holds, presented.
#[derive(Clone, Copy, Debug, Default)]
pub struct BearerPresenter;

impl Presenter for BearerPresenter {
    fn mechanism(&self) -> Mechanism {
        mechanism::bearer()
    }

    fn forms(&self) -> &'static [Form] {
        &[AUTHORIZATION]
    }

    fn present(
        &self,
        identity: Identity<'_>,
        form: Form,
        _channel: &Channel,
    ) -> Result<Box<dyn Exchange>, AuthenticateError> {
        if form != AUTHORIZATION {
            return Err(authenticate::present::unpresented(&self.mechanism(), form));
        }
        let token = b64token(identity.held(SecretKind::Password, "bearer")?)?;
        Ok(Once::saying(Said::credential("Bearer", token)))
    }
}

/// `token` where it is a `b64token` (RFC 6750 section 2.1).
///
/// # Errors
///
/// Never saying the token, where it is empty or holds a character a
/// `b64token` does not: letters, digits, `-`, `.`, `_`, `~`, `+` and `/`,
/// then `=` alone.
pub fn b64token(token: &str) -> Result<&str, AuthenticateError> {
    let body = token.trim_end_matches('=');
    let allowed =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '+' | '/');
    if body.is_empty() || !body.chars().all(allowed) {
        return Err(AuthenticateError::new(
            "the bearer token is no b64token (RFC 6750 section 2.1), and is not sent",
        ));
    }
    Ok(token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use xcore::{Secret, SecretName};

    fn token(value: &str) -> Secret {
        let name =
            SecretName::new("party-x.token").expect("party-x.token should be a secret's name");
        Secret::new(name, SecretKind::Password, value.as_bytes().to_vec())
            .expect("the token should be a password secret")
    }

    #[test]
    fn a_token_goes_out_as_an_authorization_and_is_never_printed() {
        let held = token("ya29.a0-_~+/x==");
        let said = BearerPresenter
            .said(
                Identity::new("party-x", &held),
                AUTHORIZATION,
                &Channel::protected(),
            )
            .expect("the token should be said");
        assert_eq!(
            said.text().expect("what bearer says should be text"),
            "Bearer ya29.a0-_~+/x=="
        );
        assert!(!format!("{said:?}").contains("ya29"));
    }

    #[test]
    fn a_token_that_is_no_b64token_is_refused_without_being_said() {
        for refused in ["=", "==", "drawn-1\r\nX-Forged: 1", "two words", "a=b"] {
            let held = token(refused);
            let failure = BearerPresenter
                .said(
                    Identity::new("party-x", &held),
                    AUTHORIZATION,
                    &Channel::protected(),
                )
                .expect_err("a token that is no b64token should be refused");
            assert!(!failure.message.contains(refused), "{failure}");
        }
        assert_matches!(b64token(""), Err(_));
        let held = token("t");
        let sasl = Form::new(Frame::Sasl, "OAUTHBEARER");
        let refused = BearerPresenter
            .present(Identity::new("party-x", &held), sasl, &Channel::protected())
            .err()
            .expect("a bearer token should not be presented in SASL");
        assert!(
            refused.message.contains("is not presented in SASL"),
            "{refused}"
        );
    }
}
