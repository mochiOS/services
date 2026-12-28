//! ViewKit presentation of the common broker-owned execution question.
//! Selecting a button is a proposal only. The capability broker, not this
//! view, validates scanout/focus, physical input and the final one-shot grant.
use mochi_user_platform::capability::{
    administrator,
    consent::{Choice, Correlation, prompt, question},
};
use std::cell::Cell;
use std::rc::Rc;
use viewkit::event::EventContext;
use viewkit::prelude::*;
use zeroize::Zeroizing;

use crate::login_language::LoginLanguage;

mod requester;

struct AdminPrompt {
    title: &'static str,
    action: &'static str,
    destructive: bool,
    requester: Option<requester::Requester>,
}
impl AdminPrompt {
    fn new(operation: question::Operation, lang: LoginLanguage, images: &[u8]) -> Self {
        use question::Operation::*;
        let (title, action) = match operation {
            Install => (
                lang.text("Install application", "アプリをインストール"),
                lang.text("Install", "インストール"),
            ),
            Update => (
                lang.text("Update application", "アプリを更新"),
                lang.text("Update", "更新"),
            ),
            Remove => (
                lang.text("Remove application", "アプリを削除"),
                lang.text("Remove", "削除"),
            ),
            Authenticate => (
                lang.text("Administrator authentication", "管理者認証"),
                lang.text("Authenticate", "認証"),
            ),
        };
        Self {
            title,
            action,
            destructive: operation == Remove,
            requester: requester::resolve(images),
        }
    }
}

pub struct Presentation {
    admin: Option<AdminPrompt>,
    language: LoginLanguage,
    expanded: State<bool>,
    edit_account: State<bool>,
    pending_focus: Rc<Cell<Option<viewkit::accessibility::AccessibilityIdentity>>>,
    has_account: State<bool>,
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
        let admin = question
            .administrator
            .map(|_| AdminPrompt::new(question.operation, language, question.images));
        Ok(Self {
            language,
            admin,
            expanded: State::new(false),
            edit_account: State::new(false),
            pending_focus: Rc::new(Cell::new(None)),
            has_account: State::new(!username.value().trim().is_empty()),
            details: ScrollState::new(),
            bytes: bytes.to_vec(),
            username,
            password,
        })
    }

    pub fn editing_account(&self) -> Option<String> {
        self.username.is_focused().then(|| self.username.value())
    }

    // ViewKit dispatches Enter to siblings too. Move focus only after all
    // fields have handled the event so one key cannot also submit credentials.
    pub fn finish_event(&self, previous: Option<String>, context: &mut EventContext<'_>) {
        if previous.is_some_and(|name| name != self.username.value()) {
            self.password.clear();
            self.has_account.set_if_changed(!self.username.value().trim().is_empty());
            context.request_redraw();
        }
        if let Some(identity) = self.pending_focus.take() {
            context.request_keyboard_focus_after_layout(identity);
        }
    }

    pub fn admin_title(&self) -> Option<&'static str> {
        self.admin.as_ref().map(|p| p.title)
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
            let has_account = self.has_account.clone();
            let username = self.username.clone();
            let password = self.password.clone();
            let submit = Rc::new(move || {
                let name = username.value();
                if name.trim().is_empty() {
                    password.set_focused(false);
                    username.set_focused(true);
                    return;
                }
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
            let model = self
                .admin
                .as_ref()
                .expect("decoded administrator presentation");
            let lang = self.language;
            let account = self.username.clone();
            let focus = Rc::clone(&self.pending_focus);
            let password_id = self.password.identity();
            let icon: Box<dyn View> = match &model.requester {
                Some(app) => {
                    Box::new(Image::new(app.image.clone()).content_mode(ImageContentMode::Fit))
                }
                None => Box::new(Icon::new(IconName::Lock).size(44.0)),
            };
            let source = model
                .requester
                .as_ref()
                .map(|app| app.name.as_str())
                .unwrap_or(offer.package);
            let mut details = VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Small);
            if let Some(name) = question.target {
                let summary = match question.operation {
                    question::Operation::Install => format!("「{name}」をインストールしますか？"),
                    question::Operation::Update => format!("「{name}」を更新しますか？"),
                    question::Operation::Remove => format!("「{name}」を削除しますか？"),
                    _ => model.title.to_string(),
                };
                let toggle = self.expanded.clone();
                details = details
                    .child(
                        Text::body_emphasized(if lang == LoginLanguage::Japanese {
                            summary
                        } else {
                            format!("{} {name}?", model.action)
                        })
                        .alignment(TextAlignment::Center),
                    )
                    .child(
                        HStack::new()
                            .gap(StackGap::Small)
                            .child(Text::caption(format!(
                                "{}  {source}",
                                lang.text("Requested by", "要求元")
                            )))
                            .child(
                                Button::new(if toggle.get() {
                                    lang.text("Hide details", "詳細を閉じる")
                                } else {
                                    lang.text("Details", "詳細")
                                })
                                .style(ButtonStyle::Ghost)
                                .on_click(move || toggle.set(!toggle.get())),
                            ),
                    );
            }
            if question.target.is_none() || self.expanded.get() {
                details = details
                    .child(
                        Text::body(admin.description.to_owned()).alignment(TextAlignment::Center),
                    )
                    .child(Text::caption(offer.package.to_owned()));
            }
            let mut fields = VStack::new()
                .alignment(StackAlignment::Start)
                .gap(StackGap::Small);
            if admin.username.is_empty() || self.edit_account.get() {
                fields = fields
                    .child(Text::label(
                        lang.text("Administrator account", "管理者アカウント"),
                    ))
                    .child(
                        TextField::with_interaction(self.username.clone())
                            .size(TextFieldSize::Large)
                            .on_submit(move || {
                                if !account.value().trim().is_empty() {
                                    focus.set(Some(password_id));
                                }
                            })
                            .width(376.0),
                    );
            } else {
                let edit = self.edit_account.clone();
                let ready = has_account.clone();
                let password = self.password.clone();
                fields = fields.child(
                    HStack::new()
                        .gap(StackGap::Small)
                        .child(Text::label(admin.username.to_string()))
                        .child(
                            Button::new(lang.text("Other account", "別のアカウントを使う"))
                                .style(ButtonStyle::Ghost)
                                .on_click(move || {
                                    password.clear();
                                    password.set_focused(false);
                                    account.clear();
                                    ready.set(false);
                                    focus.set(Some(account.identity()));
                                    edit.set(true);
                                }),
                        ),
                );
            }
            let fields = fields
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
                    Button::new(model.action)
                        .enabled(has_account.get())
                        .style(if model.destructive {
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
                    .accessibility_label(model.title)
                    .on_dismiss(move || cancel(correlation, Choice::Deny))
                    .content(
                        VStack::new()
                            .alignment(StackAlignment::Center)
                            .distribution(StackDistribution::Center)
                            .gap(StackGap::Medium)
                            .child(icon.width(52.0).height(52.0))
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
mod tests {
    use super::*;
    #[test]
    fn operation_is_typed_and_independent_of_display_text() {
        use question::Operation::*;
        for (op, label) in [
            (Install, "インストール"),
            (Update, "更新"),
            (Remove, "削除"),
            (Authenticate, "認証"),
        ] {
            let model = AdminPrompt::new(op, LoginLanguage::Japanese, &[]);
            assert_eq!(model.action, label);
            assert_eq!(model.destructive, op == Remove);
            assert!(model.requester.is_none());
        }
    }
}
