// Copyright © The Daybrite Project
// SPDX-License-Identifier: MPL-2.0

//! Sign in with Apple, the native way: `ASAuthorizationAppleIDProvider` on iOS and macOS,
//! through the Swift arm in `native.rs`. The system sheet signs the person in with their Apple
//! Account (Face ID, Touch ID or the device passcode) and returns an identity token, an
//! authorization code, and, the first time only, the name and email they chose to share.
//!
//! On every other platform [`support`] reports `Unsupported`; Apple offers the web flow there,
//! which is an OpenID Connect authorization against `https://appleid.apple.com` with a Services
//! ID as the client and an `https://` redirect the app's server receives (`response_mode=form_post`).
//!
//! # Verify the identity token on the server
//!
//! The identity token is a JWS Apple signs (RS256, keys at `https://appleid.apple.com/auth/keys`)
//! whose `sub` is the person's stable identifier for this app; `email` and the `nonce` echoed
//! from [`SignInWithApple::nonce`] are inside. A server that accepts it verifies the signature,
//! the `iss` (`https://appleid.apple.com`), the `aud` (the app's bundle id), the expiry and the
//! nonce; [`crate::jwt`] does the same on the device.
//!
//! The `nonce` crosses to Apple as its SHA-256 (Apple's rule), and comes back in the token as
//! the hash too; compare against [`AppleCredential::hashed_nonce`].

use serde::Deserialize;

use crate::native::{
    apple_credential_state_native_async, apple_sign_in_native_async, apple_sign_in_native_support,
};
use crate::{AuthError, Support, crypto};

/// What the sheet asks the person to share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppleScope {
    /// The person's name (shared the first time only; keep it).
    FullName,
    /// The email, or Apple's private relay address.
    Email,
}

/// A Sign in with Apple request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct SignInWithApple {
    scopes: Vec<AppleScope>,
    nonce: Option<String>,
    state: Option<String>,
}

impl SignInWithApple {
    /// A request for the name and email.
    pub fn new() -> Self {
        SignInWithApple {
            scopes: vec![AppleScope::FullName, AppleScope::Email],
            nonce: None,
            state: None,
        }
    }

    /// Which details to ask for. Empty asks for none: the token still carries `sub`.
    pub fn scopes(mut self, scopes: impl IntoIterator<Item = AppleScope>) -> Self {
        self.scopes = scopes.into_iter().collect();
        self
    }

    /// A value the identity token must echo (as its SHA-256), so a server can tie the token
    /// to this request. One is generated when none is given.
    pub fn nonce(mut self, nonce: impl Into<String>) -> Self {
        self.nonce = Some(nonce.into());
        self
    }

    /// A value handed back untouched with the credential.
    pub fn state(mut self, state: impl Into<String>) -> Self {
        self.state = Some(state.into());
        self
    }
}

impl Default for SignInWithApple {
    fn default() -> Self {
        Self::new()
    }
}

/// Apple's assessment of whether the person is likely real (iOS 14, macOS 11 and later).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealUserStatus {
    /// Apple does not know (an older device, or a Mac).
    Unsupported,
    /// Nothing said either way.
    Unknown,
    /// Likely a real person.
    LikelyReal,
}

/// A signed-in Apple Account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppleCredential {
    /// The person's stable identifier for this app (the token's `sub`).
    pub user: String,
    /// The identity token, a JWS Apple signed: send it to the server.
    pub identity_token: String,
    /// A short-lived code the server may exchange at Apple's token endpoint.
    pub authorization_code: String,
    /// The email or private relay address, the first time it is shared.
    pub email: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub real_user_status: RealUserStatus,
    /// The nonce given (or generated) for this request, in clear.
    pub nonce: String,
    /// The SHA-256 of the nonce as base64url: what the identity token's `nonce` claim holds.
    pub hashed_nonce: String,
    /// The `state` given, echoed.
    pub state: Option<String>,
}

#[derive(Deserialize)]
struct Answer {
    user: String,
    #[serde(rename = "identityToken")]
    identity_token: String,
    #[serde(rename = "authorizationCode")]
    authorization_code: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, rename = "givenName")]
    given_name: Option<String>,
    #[serde(default, rename = "familyName")]
    family_name: Option<String>,
    #[serde(default, rename = "realUserStatus")]
    real_user_status: i32,
    #[serde(default)]
    state: Option<String>,
}

/// Whether the native sheet exists here (iOS 13, macOS 10.15 and later).
pub fn support() -> Support {
    if cfg!(any(target_os = "ios", target_os = "macos")) {
        apple_sign_in_native_support()
    } else {
        Support::Unsupported
    }
}

/// Show the Sign in with Apple sheet.
///
/// # Errors
///
/// The future resolves to [`AuthError::Unsupported`] where the native sheet does not exist,
/// [`AuthError::Cancelled`] when the person dismisses it, and the platform's error otherwise.
pub fn sign_in(
    request: SignInWithApple,
) -> impl std::future::Future<Output = Result<AppleCredential, AuthError>> + Send {
    let (tx, rx) = day_async::oneshot();
    start(request, Box::new(move |answer| tx.send(answer)));
    async move { rx.await.unwrap_or(Err(AuthError::Cancelled)) }
}

fn start(
    request: SignInWithApple,
    on_done: Box<dyn FnOnce(Result<AppleCredential, AuthError>) + Send>,
) {
    if support() == Support::Unsupported {
        on_done(Err(AuthError::Unsupported));
        return;
    }
    let nonce = match request.nonce {
        Some(n) => n,
        None => match crypto::random_token(32) {
            Ok(n) => n,
            Err(e) => {
                on_done(Err(e));
                return;
            }
        },
    };
    let hashed_nonce = crypto::base64url(&crypto::sha256(nonce.as_bytes()));
    // Apple wants the hex digest in the request; the token echoes the same digest.
    let request_nonce = crypto::hex(&crypto::sha256(nonce.as_bytes()));
    let scopes: Vec<&str> = request
        .scopes
        .iter()
        .map(|s| match s {
            AppleScope::FullName => "fullName",
            AppleScope::Email => "email",
        })
        .collect();
    let state = request.state.clone();
    let state_arg = state.clone().unwrap_or_default();
    let scopes = scopes.join(",");
    let _ = apple_sign_in_native_async(&scopes, &request_nonce, &state_arg, move |answer| {
        on_done(match answer {
            Ok(text) if text == "cancelled" => Err(AuthError::Cancelled),
            Ok(text) if text == "unsupported" => Err(AuthError::Unsupported),
            Ok(text) if text.starts_with("error:") => {
                Err(AuthError::Platform(text[6..].to_string()))
            }
            Ok(json) => match serde_json::from_str::<Answer>(&json) {
                Ok(a) => Ok(AppleCredential {
                    user: a.user,
                    identity_token: a.identity_token,
                    authorization_code: a.authorization_code,
                    email: a.email.filter(|e| !e.is_empty()),
                    given_name: a.given_name.filter(|e| !e.is_empty()),
                    family_name: a.family_name.filter(|e| !e.is_empty()),
                    real_user_status: match a.real_user_status {
                        1 => RealUserStatus::Unknown,
                        2 => RealUserStatus::LikelyReal,
                        _ => RealUserStatus::Unsupported,
                    },
                    nonce: nonce.clone(),
                    hashed_nonce: hashed_nonce.clone(),
                    state: a.state.filter(|s| !s.is_empty()).or(state.clone()),
                }),
                Err(e) => Err(AuthError::Platform(format!("credential JSON: {e}"))),
            },
            Err(e) => Err(AuthError::from(e)),
        });
    });
}

/// Whether the person is still signed in with Apple for this app, the state an app checks at
/// launch to decide whether to show its content or the sign-in sheet again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialState {
    /// The credential is good.
    Authorized,
    /// The person stopped using Apple to sign in to this app: sign them out.
    Revoked,
    /// Apple does not know this identifier.
    NotFound,
}

/// Ask Apple whether `user` (an [`AppleCredential::user`]) is still authorized.
///
/// # Errors
///
/// The future resolves to [`AuthError::Unsupported`] where the native sheet does not exist, and
/// to the platform's error when the lookup fails.
pub fn credential_state(
    user: &str,
) -> impl std::future::Future<Output = Result<CredentialState, AuthError>> + Send {
    let (tx, rx) = day_async::oneshot();
    if support() == Support::Unsupported {
        tx.send(Err(AuthError::Unsupported));
    } else {
        let _ = apple_credential_state_native_async(user, move |answer| {
            tx.send(match answer {
                Ok(1) => Ok(CredentialState::Authorized),
                Ok(2) => Ok(CredentialState::Revoked),
                Ok(_) => Ok(CredentialState::NotFound),
                Err(e) => Err(AuthError::from(e)),
            });
        });
    }
    async move { rx.await.unwrap_or(Err(AuthError::Cancelled)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_builder_keeps_what_it_is_given() {
        let r = SignInWithApple::new()
            .scopes([AppleScope::Email])
            .nonce("n")
            .state("s");
        assert_eq!(r.scopes, vec![AppleScope::Email]);
        assert_eq!(r.nonce.as_deref(), Some("n"));
        assert_eq!(r.state.as_deref(), Some("s"));
        assert_eq!(SignInWithApple::default().scopes.len(), 2);
    }

    /// Without the sheet, the answer is `Unsupported`, through the callback and the future alike.
    #[test]
    fn unsupported_hosts_answer_through_the_callback() {
        if support() != Support::Unsupported {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        start(
            SignInWithApple::new(),
            Box::new(move |a| {
                let _ = tx.send(a);
            }),
        );
        assert_eq!(rx.recv().ok(), Some(Err(AuthError::Unsupported)));
    }
}

// ---------------------------------------------------------------------------
// The Sign in with Apple button
// ---------------------------------------------------------------------------

/// The piece kind of [`SignInButton`] where it is Apple's own control.
pub const BUTTON_KIND: &str = "day.part.auth.apple-button";

/// What the button says: the phrases Apple's button offers, each in the person's language.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonLabel {
    /// "Sign in with Apple".
    #[default]
    SignIn,
    /// "Continue with Apple".
    Continue,
    /// "Sign up with Apple".
    SignUp,
}

impl ButtonLabel {
    /// `ASAuthorizationAppleIDButtonType`.
    #[cfg_attr(
        not(any(
            all(feature = "uikit", target_os = "ios"),
            all(feature = "appkit", target_os = "macos")
        )),
        expect(dead_code, reason = "only the Apple renderers read the native value")
    )]
    fn native(self) -> isize {
        match self {
            ButtonLabel::SignIn => 0,
            ButtonLabel::Continue => 1,
            ButtonLabel::SignUp => 2,
        }
    }
}

/// How the button is drawn, from the styles Apple's guidelines allow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ButtonStyle {
    /// Black in light mode and white in dark mode, chosen when the button is created.
    #[default]
    Automatic,
    /// White text on black.
    Black,
    /// Black text on white, for a dark background.
    White,
    /// Black text on white with a black outline, for a white or light background.
    WhiteOutline,
}

impl ButtonStyle {
    /// `ASAuthorizationAppleIDButtonStyle` for `dark` mode.
    #[cfg_attr(
        not(any(
            all(feature = "uikit", target_os = "ios"),
            all(feature = "appkit", target_os = "macos")
        )),
        expect(dead_code, reason = "only the Apple renderers read the native value")
    )]
    fn native(self, dark: bool) -> isize {
        match self {
            ButtonStyle::Automatic if dark => 0,
            ButtonStyle::White => 0,
            ButtonStyle::WhiteOutline => 1,
            ButtonStyle::Automatic | ButtonStyle::Black => 2,
        }
    }
}

/// [`SignInButton`]'s props where it is Apple's own control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonProps {
    pub label: ButtonLabel,
    pub style: ButtonStyle,
}

/// What can change on a realized [`SignInButton`]: nothing. Apple's button takes its phrase and
/// style when it is created, and a page that wants another one builds another button.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ButtonPatch {}

/// Whether [`SignInButton`] is Apple's own control here: on iOS and macOS, built with the
/// `uikit` or `appkit` feature that `day build` turns on. Elsewhere it is a Day button.
pub fn button_support() -> Support {
    if cfg!(any(
        all(feature = "uikit", target_os = "ios"),
        all(feature = "appkit", target_os = "macos")
    )) {
        Support::Native
    } else {
        Support::Unsupported
    }
}

/// The Sign in with Apple button: `ASAuthorizationAppleIDButton` on iOS and macOS, which draws
/// Apple's logo and phrase in the person's language at the size it is given, as Apple's
/// guidelines require of an app that offers Sign in with Apple. Pressing it runs `action`,
/// which usually calls [`sign_in`].
///
/// Everywhere else it is a prominent Day button showing `label`, so one page builds on every
/// platform; Apple's native sheet exists only on its own platforms ([`support`]).
///
/// ```no_run
/// # use day_part_auth::apple::{self, SignInWithApple};
/// # fn page(title: &'static str) -> impl day_core::Piece {
/// apple::sign_in_button(title, || {
///     day_core::task(async {
///         let _ = apple::sign_in(SignInWithApple::new()).await;
///     });
/// })
/// # }
/// ```
pub fn sign_in_button<M>(
    label: impl day_pieces::IntoText<M>,
    action: impl Fn() + 'static,
) -> SignInButton {
    let action: std::rc::Rc<dyn Fn()> = std::rc::Rc::new(action);
    let pressed = action.clone();
    SignInButton {
        props: ButtonProps::default(),
        fallback: day_pieces::button(label)
            .prominent()
            .action(move || pressed()),
        action,
    }
}

/// See [`sign_in_button`].
#[must_use]
pub struct SignInButton {
    props: ButtonProps,
    fallback: day_pieces::Button,
    action: std::rc::Rc<dyn Fn()>,
}

impl SignInButton {
    /// The phrase Apple's button shows. The fallback button keeps the app's own label.
    pub fn label(mut self, label: ButtonLabel) -> Self {
        self.props.label = label;
        self
    }

    /// How Apple's button is drawn.
    pub fn style(mut self, style: ButtonStyle) -> Self {
        self.props.style = style;
        self
    }
}

impl day_core::Piece for SignInButton {
    fn build(self, cx: &mut day_core::BuildCx) -> day_core::RNode {
        if button_support() != Support::Native {
            return self.fallback.build(cx);
        }
        // As wide as it is offered, at the height the renderer measures.
        let node = cx.leaf(
            BUTTON_KIND,
            &self.props,
            day_core::Flex {
                grow_w: true,
                ..Default::default()
            },
        );
        let action = self.action;
        cx.on(node, move |ev| {
            if matches!(ev, day_spec::Event::Pressed) {
                action();
            }
        });
        node
    }
}

/// UIKit: `ASAuthorizationAppleIDButton`, a `UIControl` whose touch-up runs a `UIAction`.
#[cfg(all(feature = "uikit", target_os = "ios"))]
mod uikit_button {
    use super::{BUTTON_KIND, ButtonPatch, ButtonProps};
    use day_spec::{Event, NodeId};
    use day_toolkit_uikit::Uikit;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{MainThreadMarker, msg_send};
    use objc2_ui_kit::UIView;

    /// `UIControlEventPrimaryActionTriggered`.
    const PRIMARY_ACTION: usize = 1 << 13;
    /// `UIUserInterfaceStyleDark`.
    const DARK: isize = 2;
    /// The height Apple's guidelines give the button beside other full-width controls.
    const HEIGHT: f64 = 50.0;

    fn make(_backend: &mut Uikit, p: &ButtonProps, id: NodeId) -> Retained<UIView> {
        let mtm = MainThreadMarker::new().expect("UIKit realizes on the main thread");
        let Some(cls) = AnyClass::get(c"ASAuthorizationAppleIDButton") else {
            return UIView::new(mtm);
        };
        // SAFETY: UITraitCollection answers `currentTraitCollection`, whose
        // `userInterfaceStyle` is an NSInteger; main thread.
        let dark = unsafe {
            let traits: *mut AnyObject = msg_send![
                AnyClass::get(c"UITraitCollection").expect("UIKit"),
                currentTraitCollection
            ];
            let style: isize = msg_send![traits, userInterfaceStyle];
            style == DARK
        };
        let handler = block2::RcBlock::new(move |_: *mut AnyObject| {
            day_spec::ffi_guard::contain((), || day_toolkit_uikit::emit(id, Event::Pressed));
        });
        // SAFETY: AuthenticationServices (linked by the app, see Cargo.toml) declares
        // `+[ASAuthorizationAppleIDButton buttonWithType:style:]` taking two NSIntegers and
        // returning a UIControl; `+[UIAction actionWithHandler:]` copies the block, and
        // `addAction:forControlEvents:` (iOS 14, below Day's floor) retains the action.
        unsafe {
            let button: Option<Retained<UIView>> = msg_send![
                cls,
                buttonWithType: p.label.native(),
                style: p.style.native(dark)
            ];
            let Some(button) = button else {
                return UIView::new(mtm);
            };
            if let Some(action_cls) = AnyClass::get(c"UIAction") {
                let action: *mut AnyObject = msg_send![action_cls, actionWithHandler: &*handler];
                let _: () =
                    msg_send![&*button, addAction: action, forControlEvents: PRIMARY_ACTION];
            }
            button
        }
    }

    fn update(_backend: &mut Uikit, _h: &Retained<UIView>, patch: &ButtonPatch) {
        match *patch {}
    }

    fn measure(
        _backend: &mut Uikit,
        _h: &Retained<UIView>,
        p: day_spec::Proposal,
    ) -> day_spec::Size {
        day_spec::Size::new(p.width.unwrap_or(0.0), HEIGHT)
    }

    day_spec::renderer!(day_toolkit_uikit::RENDERERS, Uikit,
        kind: BUTTON_KIND, props: ButtonProps, patch: ButtonPatch, make: make, update: update,
        measure: measure);
}

/// AppKit: `ASAuthorizationAppleIDButton`, an `NSControl` whose action reaches a small target
/// kept alive as the button's associated object (a control holds its target weakly).
#[cfg(all(feature = "appkit", target_os = "macos"))]
mod appkit_button {
    use super::{BUTTON_KIND, ButtonPatch, ButtonProps};
    use day_spec::{Event, NodeId};
    use day_toolkit_appkit::AppKit;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::NSView;
    use objc2_foundation::NSObject;

    /// The height of a regular-size macOS push button.
    const HEIGHT: f64 = 32.0;

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "DayAppleButtonTarget"]
        #[ivars = NodeId]
        struct Target;

        impl Target {
            #[unsafe(method(pressed:))]
            fn pressed(&self, _sender: *mut AnyObject) {
                let id = *self.ivars();
                day_spec::ffi_guard::contain((), || day_toolkit_appkit::emit(id, Event::Pressed));
            }
        }
    );

    /// The key the target hangs from on its button: this static's address.
    static TARGET_KEY: u8 = 0;

    fn make(_backend: &mut AppKit, p: &ButtonProps, id: NodeId) -> Retained<NSView> {
        let mtm = MainThreadMarker::new().expect("AppKit realizes on the main thread");
        let Some(cls) = AnyClass::get(c"ASAuthorizationAppleIDButton") else {
            return NSView::new(mtm);
        };
        let dark = day_core::dark_mode();
        let target: Retained<Target> = {
            let this = Target::alloc(mtm).set_ivars(id);
            // SAFETY: NSObject's `init` on a fresh allocation with its ivars set.
            unsafe { msg_send![super(this), init] }
        };
        // SAFETY: AuthenticationServices (linked by the app, see Cargo.toml) declares
        // `+[ASAuthorizationAppleIDButton buttonWithType:style:]` taking two NSIntegers and
        // returning an NSControl, which takes a target and an action. The associated object
        // retains the target for as long as the button lives.
        unsafe {
            let button: Option<Retained<NSView>> = msg_send![
                cls,
                buttonWithType: p.label.native(),
                style: p.style.native(dark)
            ];
            let Some(button) = button else {
                return NSView::new(mtm);
            };
            let _: () = msg_send![&*button, setTarget: &*target];
            let _: () = msg_send![&*button, setAction: sel!(pressed:)];
            objc2::ffi::objc_setAssociatedObject(
                Retained::as_ptr(&button).cast_mut().cast(),
                (&raw const TARGET_KEY).cast(),
                Retained::as_ptr(&target).cast_mut().cast(),
                objc2::ffi::OBJC_ASSOCIATION_RETAIN_NONATOMIC,
            );
            button
        }
    }

    fn update(_backend: &mut AppKit, _h: &Retained<NSView>, patch: &ButtonPatch) {
        match *patch {}
    }

    fn measure(
        _backend: &mut AppKit,
        _h: &Retained<NSView>,
        p: day_spec::Proposal,
    ) -> day_spec::Size {
        day_spec::Size::new(p.width.unwrap_or(0.0), HEIGHT)
    }

    day_spec::renderer!(day_toolkit_appkit::RENDERERS, AppKit,
        kind: BUTTON_KIND, props: ButtonProps, patch: ButtonPatch, make: make, update: update,
        measure: measure);
}
