//! ViewKit presentation of the common broker-owned execution question.
//! Selecting a button is a proposal only. The capability broker, not this
//! view, validates scanout/focus, physical input and the final one-shot grant.
use mochi_user_platform::capability::{
    administrator,
    consent::{Choice, Correlation, prompt, question},
};
use std::rc::Rc;
use viewkit::prelude::*;
use zeroize::Zeroizing;

use crate::login_language::LoginLanguage;

struct PackagePrompt {
    destructive: bool,
    title: &'static str,
    action: &'static str,
    name: String,
    version: String,
    id: String,
    publisher: String,
}

// Presentation only. Never infer an operation from an application name.
// Unknown or ambiguous broker descriptions keep the original prompt.
fn package_prompt(cap: &str, description: &str, lang: LoginLanguage) -> Option<PackagePrompt> {
    let (prefix, title, action) = match cap {
        "package.install" => (
            "Install ",
            lang.text("Install application", "アプリをインストール"),
            lang.text("Install", "インストール"),
        ),
        "package.update" => (
            "Update ",
            lang.text("Update application", "アプリを更新"),
            lang.text("Update", "更新"),
        ),
        "package.remove" => (
            "Remove ",
            lang.text("Remove application", "アプリを削除"),
            lang.text("Remove", "削除"),
        ),
        _ => return None,
    };
    let (subject, publisher) = description
        .strip_prefix(prefix)?
        .rsplit_once(" — Publisher: ")?;
    let (subject, version) = subject.rsplit_once(") version ")?;
    let (name, id) = subject.rsplit_once(" (")?;
    if [name, version, id, publisher].iter().any(|s| s.is_empty())
        || name.contains(") version ")
        || name.contains(" — Publisher: ")
        || [id, version, publisher]
            .iter()
            .any(|s| s.contains(char::is_whitespace))
    {
        return None;
    }
    Some(PackagePrompt {
        title,
        action,
        destructive: cap == "package.remove",
        name: name.to_owned(),
        version: version.to_owned(),
        id: id.to_owned(),
        publisher: publisher.to_owned(),
    })
}

pub struct Presentation {
    package: Option<PackagePrompt>,
    language: LoginLanguage,
    details: ScrollState,
    bytes: Vec<u8>,
    username: TextFieldInteractionState,
    password: TextFieldInteractionState,
}

impl Presentation {
    /// The caller must authenticate the broker transport before constructing
    /// this view. Neither command-line labels nor stdin supply this payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, mochi_user_platform::capability::consent::Error> {
        let question = question::decode(bytes)?;
        let username = TextFieldInteractionState::new();
        let password = TextFieldInteractionState::new();
        if let Some(admin) = &question.administrator {
            username.set_value(admin.username);
            password.set_focused(!admin.username.is_empty());
            username.set_focused(admin.username.is_empty());
        }
        let language = LoginLanguage::current();
        let package = question.administrator.and_then(|admin| {
            let mut caps = question.offer.capabilities();
            let first = caps.next()?;
            if caps.next().is_some() {
                return None;
            }
            package_prompt(first, admin.description, language)
        });
        Ok(Self {
            language,
            package,
            details: ScrollState::new(),
            bytes: bytes.to_vec(),
            username,
            password,
        })
    }

    pub fn package_title(&self) -> Option<&'static str> {
        self.package.as_ref().map(|p| p.title)
    }

    pub fn binding(&self) -> viewkit::platform::ProtectedPresentation {
        let correlation = question::decode(&self.bytes).unwrap().offer.correlation;
        viewkit::platform::ProtectedPresentation {
            ticket: correlation.ticket.id,
            challenge: correlation.ticket.challenge,
            display: correlation.display,
        }
    }

    /// Use this binding with App::protected_presentation_for_window. A
    /// rendered view alone must not be reported as protected scanout.
    pub fn content(
        &self,
        propose: impl Fn(Correlation, Choice) + 'static,
        authenticate: impl Fn(&[u8]) -> bool + 'static,
    ) -> Box<dyn View> {
        let question = question::decode(&self.bytes).unwrap();
        let offer = question.offer;
        if let Some(admin) = question.administrator {
            let username = self.username.clone();
            let password = self.password.clone();
            let submit = Rc::new(move || {
                let name = username.value();
                // Borrow the field without clearing until arming/physical input
                // synchronization has succeeded; EAGAIN does not lose typing.
                let value = Zeroizing::new(password.value());
                let mut bytes = Zeroizing::new([0; administrator::MAX_CREDENTIAL_BYTES]);
                if let Ok(length) = administrator::encode_credentials(
                    administrator::Credentials {
                        correlation: offer.correlation,
                        name: &name,
                        password: value.as_bytes(),
                    },
                    &mut bytes[..],
                ) {
                    if authenticate(&bytes[..length]) {
                        password.clear();
                    }
                }
            });
            let on_enter = Rc::clone(&submit);
            let correlation = offer.correlation;
            let propose = Rc::new(propose);
            let cancel = Rc::clone(&propose);
            if let Some(package) = &self.package {
                let lang = self.language;
                let account = self.username.clone();
                let password = self.password.clone();
                let details = VStack::new()
                    .alignment(StackAlignment::Center)
                    .gap(StackGap::Small)
                    .child(
                        Text::body_emphasized(format!("{}  ·  {}", package.name, package.version))
                            .alignment(TextAlignment::Center),
                    )
                    .child(Text::caption(package.id.clone()).tone(TextTone::Secondary))
                    .child(
                        Text::caption(format!(
                            "{}  {}",
                            lang.text("Publisher", "発行者"),
                            package.publisher
                        ))
                        .tone(TextTone::Secondary),
                    )
                    .child(
                        Text::caption(format!(
                            "{}  {}",
                            lang.text("Requested by", "要求元"),
                            offer.package
                        ))
                        .tone(TextTone::Secondary),
                    );
                let fields = VStack::new()
                    .alignment(StackAlignment::Start)
                    .gap(StackGap::Small)
                    .child(Text::label(
                        lang.text("Administrator account", "管理者アカウント"),
                    ))
                    .child(
                        TextField::with_interaction(self.username.clone())
                            .size(TextFieldSize::Large)
                            .on_submit(move || {
                                account.set_focused(false);
                                password.set_focused(true);
                            })
                            .width(376.0),
                    )
                    .child(Text::label(lang.text("Password", "パスワード")))
                    .child(
                        TextField::with_interaction(self.password.clone())
                            .size(TextFieldSize::Large)
                            .secure(true)
                            .on_submit(move || on_enter())
                            .width(376.0),
                    );
                let actions = HStack::new()
                    .gap(StackGap::Medium)
                    .child(
                        Button::new(lang.text("Cancel", "キャンセル"))
                            .style(ButtonStyle::Standard)
                            .size(ButtonSize::Medium)
                            .on_click(move || propose(correlation, Choice::Deny))
                            .width(180.0),
                    )
                    .child(
                        Button::new(package.action)
                            .style(if package.destructive {
                                ButtonStyle::Danger
                            } else {
                                ButtonStyle::Accent
                            })
                            .size(ButtonSize::Medium)
                            .on_click(move || submit())
                            .width(180.0),
                    );
                return Box::new(
                    Dialog::new()
                        .accessibility_label(package.title)
                        .on_dismiss(move || cancel(correlation, Choice::Deny))
                        .content(
                            VStack::new()
                                .alignment(StackAlignment::Center)
                                .distribution(StackDistribution::Center)
                                .gap(StackGap::Medium)
                                .child(Icon::new(IconName::Lock).size(36.0))
                                .child(Text::styled(package.title, TextRole::TitleMedium))
                                .child(
                                    Scroll::new(self.details.clone())
                                        .content(details)
                                        .width(400.0)
                                        .height(94.0),
                                )
                                .child(fields)
                                .child(actions),
                        ),
                );
            }
            return Box::new(
                Dialog::new()
                    .accessibility_label("Administrator authentication")
                    .on_dismiss(move || cancel(correlation, Choice::Deny))
                    .content(
                        VStack::new()
                            .gap(StackGap::Large)
                            .child(Text::styled(
                                "Administrator authentication",
                                TextRole::TitleMedium,
                            ))
                            .child(Text::body(admin.description.to_owned()))
                            .child(
                                Text::body(format!("Application: {}", offer.package))
                                    .tone(TextTone::Secondary),
                            )
                            .child(
                                TextField::with_interaction(self.username.clone())
                                    .placeholder("Administrator account"),
                            )
                            .child(
                                TextField::with_interaction(self.password.clone())
                                    .placeholder("Password")
                                    .secure(true)
                                    .on_submit(move || on_enter()),
                            )
                            .child(
                                HStack::new()
                                    .gap(StackGap::Medium)
                                    .child(
                                        Button::new("Cancel")
                                            .on_click(move || propose(correlation, Choice::Deny)),
                                    )
                                    .child(
                                        Button::new("Authenticate")
                                            .style(ButtonStyle::Accent)
                                            .on_click(move || submit()),
                                    ),
                            ),
                    ),
            );
        }
        let propose = Rc::new(propose);
        let mut requirements = VStack::new().gap(StackGap::Small);
        for name in offer.capabilities() {
            requirements = requirements.child(Text::styled(name.to_owned(), TextRole::Body));
        }
        let mut actions = HStack::new().gap(StackGap::Medium);
        for choice in [
            Choice::Deny,
            Choice::AllowOnce,
            Choice::AllowForProcess,
            Choice::AllowPersistently,
        ] {
            let Some(label) = offer.label(choice) else {
                continue;
            };
            let propose = propose.clone();
            let correlation = offer.correlation;
            actions = actions.child(
                Button::new(label)
                    .style(if choice == Choice::Deny {
                        ButtonStyle::Standard
                    } else {
                        ButtonStyle::Accent
                    })
                    .on_click(move || propose(correlation, choice)),
            );
        }
        let digest = offer
            .source_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Box::new(
            Dialog::new()
                .accessibility_label("Application capability permission")
                .on_dismiss(move || propose(offer.correlation, Choice::Deny))
                .content(
                    VStack::new()
                        .alignment(StackAlignment::Center)
                        .distribution(StackDistribution::Center)
                        .gap(StackGap::Large)
                        .child(Text::styled(
                            format!("Allow {} to use these capabilities?", offer.package),
                            TextRole::TitleMedium,
                        ))
                        .child(requirements)
                        .child(
                            Text::styled(format!("Source SHA-256: {digest}"), TextRole::Body)
                                .tone(TextTone::Secondary),
                        )
                        .child(actions),
                ),
        )
    }
}

impl Drop for Presentation {
    fn drop(&mut self) {
        self.password.clear();
    }
}

#[cfg(test)]
mod package_tests {
    use super::*;
    #[test]
    fn explicit_actions_follow_broker_capability() {
        for (cap, verb, label) in [
            ("package.install", "Install", "インストール"),
            ("package.update", "Update", "更新"),
            ("package.remove", "Remove", "削除"),
        ] {
            let text = format!(
                "{verb} Hello World (org.mochios.hello) version 1.0.0 — Publisher: developer"
            );
            let prompt = package_prompt(cap, &text, LoginLanguage::Japanese).unwrap();
            assert_eq!(prompt.action, label);
            assert_eq!(prompt.name, "Hello World");
            assert_eq!(prompt.id, "org.mochios.hello");
            assert_eq!(prompt.publisher, "developer");
            assert_eq!(prompt.destructive, verb == "Remove");
            assert!(package_prompt("process.spawn", &text, LoginLanguage::English).is_none());
        }
        assert!(
            package_prompt(
                "package.install",
                "Remove Test (org.test) version 1 — Publisher: id",
                LoginLanguage::English
            )
            .is_none()
        );
        assert!(
            package_prompt(
                "package.update",
                "Allow future Stable updates",
                LoginLanguage::English
            )
            .is_none()
        );
    }
}
