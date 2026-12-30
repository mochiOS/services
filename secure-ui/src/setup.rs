use std::cell::Cell;
use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

use mochi_user_platform::mboot_wifi::{self as wifi, WifiNetwork, WifiStatus};
use mochios_user_database::{FIRST_REGULAR_UID, UserRecord};
use mochios_user_protocol::{AddUser, MAX_MESSAGE_LEN, RemoveUser, SetPassword, Status};
use viewkit::prelude::*;
use viewkit::view::{Constraints, MeasureContext, PaintContext};

use crate::authentication::{self, AuthenticationError};

const CONTENT_WIDTH: f32 = 420.0;
const QR_IMAGE_SIZE: f32 = 152.0;
const PRIVACY_QR_PATH: &str = "/system/resources/startup/qr-privacy.png";
const TERMS_QR_PATH: &str = "/system/resources/startup/qr-terms.png";
const WIFI_STATUS_POLL_INTERVAL: Duration = Duration::from_millis(500);
const WIFI_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const HOME_DIRECTORIES: [&str; 6] = [
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
];

pub(crate) struct AccountSetup {
    page: State<usize>,
    full_name: TextFieldInteractionState,
    account_name: TextFieldInteractionState,
    password: TextFieldInteractionState,
    password_confirmation: TextFieldInteractionState,
    wifi_password: TextFieldInteractionState,
    wifi_status: State<WifiStatus>,
    wifi_networks: State<Vec<WifiNetwork>>,
    wifi_selected: State<usize>,
    wifi_connect_started_at: State<Option<Instant>>,
    network_message: State<String>,
    status: State<String>,
    created_display_name: State<String>,
    created_identity: State<Option<mochi_user_platform::service_ready::SessionIdentity>>,
    consent_prompt: State<bool>,
    privacy_setup: crate::privacy::PrivacySetup,
    privacy_qr: Option<ImageData>,
    terms_qr: Option<ImageData>,
}

impl AccountSetup {
    pub(crate) fn new() -> Self {
        Self {
            page: State::new(0),
            full_name: TextFieldInteractionState::new(),
            account_name: TextFieldInteractionState::new(),
            password: TextFieldInteractionState::new(),
            password_confirmation: TextFieldInteractionState::new(),
            wifi_password: TextFieldInteractionState::new(),
            wifi_status: State::new(wifi::status().unwrap_or_default()),
            wifi_networks: State::new(Vec::new()),
            wifi_selected: State::new(0),
            wifi_connect_started_at: State::new(None),
            network_message: State::new(String::new()),
            status: State::new(String::new()),
            created_display_name: State::new(String::new()),
            created_identity: State::new(None),
            consent_prompt: State::new(false),
            privacy_setup: crate::privacy::PrivacySetup::new(),
            privacy_qr: ImageData::from_path(PRIVACY_QR_PATH).ok(),
            terms_qr: ImageData::from_path(TERMS_QR_PATH).ok(),
        }
    }

    pub(crate) fn body(
        &self,
        next_request_id: Rc<Cell<u64>>,
        login_target: Option<mochi_user_platform::service_ready::Target>,
    ) -> Box<dyn View + 'static> {
        let content = match self.page.get() {
            0 => self.welcome_page(),
            1 => self.terms_page(),
            2 => self.network_page(),
            3 => self.account_page(next_request_id),
            _ if self.consent_prompt.get() && !self.privacy_setup.finished.get() => {
                // The privacy flow owns its own modal focus scope.
                return self.privacy_setup.body();
            }
            _ => self.completed_page(login_target),
        };
        Box::new(
            Dialog::new()
                .in_window()
                .accessibility_label("Set up mochiOS")
                .content(content),
        )
    }

    fn page_header(title: &'static str, subtitle: &'static str) -> impl View + 'static {
        VStack::new()
            .alignment(StackAlignment::Center)
            .gap(StackGap::ExtraSmall)
            .child(
                Text::styled(title, TextRole::TitleLarge)
                    .alignment(TextAlignment::Center)
                    .color(Color::WHITE),
            )
            .child(
                Text::styled(subtitle, TextRole::Body)
                    .alignment(TextAlignment::Center)
                    .color(Color::rgba(255, 255, 255, 216)),
            )
    }

    fn progress(&self) -> StackChild {
        let page = self.page.get();
        HStack::new()
            .alignment(StackAlignment::Center)
            .distribution(StackDistribution::Center)
            .gap(StackGap::Small)
            .child(progress_dot(page == 0))
            .child(progress_dot(page == 1))
            .child(progress_dot(page == 2))
            .child(progress_dot(page == 3))
            .child(progress_dot(page >= 4))
            .frame(CONTENT_WIDTH, 12.0)
    }

    fn welcome_page(&self) -> Box<dyn View + 'static> {
        let page = self.page.clone();
        Box::new(
            VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Large)
                .child(Self::page_header(
                    "Welcome to mochiOS",
                    "Let's prepare this device for you",
                ))
                .child(
                    Text::styled("Let’s get your device ready!", TextRole::Caption)
                        .alignment(TextAlignment::Center)
                        .color(Color::rgba(255, 255, 255, 216))
                        .frame(CONTENT_WIDTH, 48.0),
                )
                .child(
                    Button::new("Start Setup")
                        .style(ButtonStyle::Accent)
                        .size(ButtonSize::Large)
                        .on_click(move || page.set(1))
                        .width(CONTENT_WIDTH),
                )
                .child(self.progress()),
        )
    }

    fn terms_page(&self) -> Box<dyn View + 'static> {
        let page = self.page.clone();
        let wifi_status = self.wifi_status.clone();
        let wifi_networks = self.wifi_networks.clone();
        let network_message = self.network_message.clone();
        Box::new(
            VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Medium)
                .child(Self::page_header(
                    "Terms and Privacy",
                    "Review both documents before continuing",
                ))
                .child(
                    HStack::new()
                        .alignment(StackAlignment::Center)
                        .gap(StackGap::Medium)
                        .child(qr_card(
                            self.terms_qr.clone(),
                            "Terms of Use",
                            "policy.mochios.org/terms/",
                        ))
                        .child(qr_card(
                            self.privacy_qr.clone(),
                            "Privacy Policy",
                            "policy.mochios.org/privacy/",
                        )),
                )
                .child(
                    Text::styled(
                        "You can use a local account. Automatic reporting is disabled.",
                        TextRole::Caption,
                    )
                    .alignment(TextAlignment::Center)
                    .color(Color::rgba(255, 255, 255, 216))
                    .frame(500.0, 38.0),
                )
                .child(
                    Button::new("Continue")
                        .style(ButtonStyle::Accent)
                        .size(ButtonSize::Large)
                        .on_click(move || {
                            page.set(2);
                            refresh_wifi(&wifi_status, &wifi_networks, &network_message);
                        })
                        .width(CONTENT_WIDTH),
                )
                .child(self.progress()),
        )
    }

    fn network_page(&self) -> Box<dyn View + 'static> {
        let host = self.wifi_status.get();
        let networks = self.wifi_networks.get();
        let refresh_host = self.wifi_status.clone();
        let refresh_networks = self.wifi_networks.clone();
        let refresh_message = self.network_message.clone();
        let refresh_started_at = self.wifi_connect_started_at.clone();
        let refresh_selected = self.wifi_selected.clone();
        let refresh_password = self.wifi_password.clone();
        let scan = Button::new(if networks.is_empty() && host.connected {
            "Scan Again"
        } else if networks.is_empty() {
            "Try Again"
        } else {
            "Scan"
        })
        .style(ButtonStyle::Standard)
        .on_click(move || {
            refresh_started_at.set(None);
            refresh_selected.set(0);
            refresh_password.clear();
            refresh_password.set_focused(false);
            refresh_wifi(&refresh_host, &refresh_networks, &refresh_message);
        });

        let page = self.page.clone();
        let full_name = self.full_name.clone();
        let continue_started_at = self.wifi_connect_started_at.clone();
        let next = Button::new(if host.connected {
            "Continue"
        } else {
            "Continue Without Wi-Fi"
        })
        .style(ButtonStyle::Accent)
        .size(ButtonSize::Large)
        .on_click(move || {
            continue_started_at.set(None);
            page.set(3);
            full_name.set_focused(true);
        })
        .width(CONTENT_WIDTH);
        if networks.is_empty() {
            let title = if host.connected {
                "Wi-Fi Connected"
            } else if host.available {
                "Wi-Fi Setup"
            } else {
                "Wi-Fi Unavailable"
            };
            let detail = self.network_message.get();
            return Box::new(
                VStack::new()
                    .alignment(StackAlignment::Center)
                    .gap(StackGap::Small)
                    .child(Self::page_header(
                        title,
                        "You can configure Wi-Fi later in Settings.",
                    ))
                    .child(
                        Text::styled(detail, TextRole::Caption)
                            .alignment(TextAlignment::Center)
                            .color(Color::WHITE)
                            .frame(CONTENT_WIDTH, 32.0),
                    )
                    .child(next)
                    .child(scan.width(CONTENT_WIDTH))
                    .child(self.progress()),
            );
        }

        let selected_index = self
            .wifi_selected
            .get()
            .min(networks.len().saturating_sub(1));
        let selected_network = networks.get(selected_index).cloned();

        let mut rows = VStack::new()
            .alignment(StackAlignment::Stretch)
            .gap(StackGap::ExtraSmall);
        for (index, network) in networks.iter().enumerate() {
            let selection = self.wifi_selected.clone();
            let password = self.wifi_password.clone();
            let connect_started_at = self.wifi_connect_started_at.clone();
            let secured = network.secured;
            rows = rows.child(
                Button::new(network.ssid.clone())
                    .content(
                        HStack::new()
                            .alignment(StackAlignment::Center)
                            .distribution(StackDistribution::SpaceBetween)
                            .child(Text::styled(network.ssid.clone(), TextRole::Label))
                            .child(
                                Text::styled(
                                    format!(
                                        "{} · {} dBm",
                                        if network.secured { "Secured" } else { "Open" },
                                        network.signal
                                    ),
                                    TextRole::Caption,
                                )
                                .tone(TextTone::Secondary),
                            ),
                    )
                    .style(if index == selected_index {
                        ButtonStyle::Standard
                    } else {
                        ButtonStyle::Ghost
                    })
                    .alignment(ZStackAlignment::Leading)
                    .on_click(move || {
                        selection.set(index);
                        connect_started_at.set(None);
                        password.clear();
                        password.set_focused(secured);
                    })
                    .height(40.0),
            );
        }

        let connect_networks = self.wifi_networks.clone();
        let connect_selection = self.wifi_selected.clone();
        let connect_password = self.wifi_password.clone();
        let connect_host = self.wifi_status.clone();
        let connect_message = self.network_message.clone();
        let connect_started_at = self.wifi_connect_started_at.clone();
        let connect = Button::new("Connect")
            .style(ButtonStyle::Accent)
            .enabled(selected_network.is_some())
            .on_click(move || {
                let networks = connect_networks.get();
                let Some(network) = networks.get(connect_selection.get()) else {
                    connect_message.set("Select a Wi-Fi network.".to_owned());
                    return;
                };
                let mut password = connect_password.value();
                if network.secured && !(8..=63).contains(&password.len()) {
                    connect_message.set("Wi-Fi passwords must be 8 to 63 bytes.".to_owned());
                    clear_string(&mut password);
                    return;
                }
                match wifi::connect(network, &password) {
                    Ok(()) => {
                        connect_password.clear();
                        connect_message.set(format!("Connecting to {}...", network.ssid));
                        connect_started_at.set(Some(Instant::now()));
                        if let Ok(status) = wifi::status() {
                            connect_host.set(status);
                        }
                    }
                    Err(error) => {
                        connect_started_at.set(None);
                        connect_message.set(format!("Unable to connect: {error}"));
                    }
                }
                clear_string(&mut password);
            })
            .frame(96.0, 36.0);

        let status_summary = if host.connected {
            format!("Connected to {}", host.ssid)
        } else {
            "Choose a Wi-Fi network or continue without one.".to_owned()
        };

        Box::new(
            VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Small)
                .child(Self::page_header(
                    "Connect to a Network",
                    "Internet access keeps trust data and system services up to date",
                ))
                .child(
                    Text::styled(status_summary, TextRole::Caption)
                        .alignment(TextAlignment::Center)
                        .color(Color::rgba(255, 255, 255, 216))
                        .frame(CONTENT_WIDTH, 24.0),
                )
                .child(
                    Card::new()
                        .content(Scroll::vertical(rows))
                        .frame(CONTENT_WIDTH, 194.0),
                )
                .child(
                    HStack::new()
                        .alignment(StackAlignment::Center)
                        .gap(StackGap::Small)
                        .child(
                            TextField::with_interaction(self.wifi_password.clone())
                                .placeholder(
                                    if selected_network
                                        .as_ref()
                                        .is_some_and(|network| network.secured)
                                    {
                                        "Wi-Fi Password"
                                    } else {
                                        "No password required"
                                    },
                                )
                                .secure(true)
                                .enabled(
                                    selected_network
                                        .as_ref()
                                        .is_some_and(|network| network.secured),
                                )
                                .frame(240.0, 36.0),
                        )
                        .child(scan.frame(76.0, 36.0))
                        .child(connect)
                        .frame(CONTENT_WIDTH, 36.0),
                )
                .child(
                    WifiConnectionStatus::new(
                        self.wifi_status.clone(),
                        self.network_message.clone(),
                        self.wifi_connect_started_at.clone(),
                    )
                    .frame(CONTENT_WIDTH, 22.0),
                )
                .child(next)
                .child(self.progress()),
        )
    }

    fn account_page(&self, next_request_id: Rc<Cell<u64>>) -> Box<dyn View + 'static> {
        let password_notice = if self.password.value().is_empty() {
            "Warning: a blank password leaves this account unprotected."
        } else {
            ""
        };
        let submit = submit_callback(
            self.full_name.clone(),
            self.account_name.clone(),
            self.password.clone(),
            self.password_confirmation.clone(),
            self.status.clone(),
            self.created_display_name.clone(),
            self.created_identity.clone(),
            self.consent_prompt.clone(),
            self.page.clone(),
            Rc::clone(&next_request_id),
        );
        Box::new(
            VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Small)
                .child(Self::page_header(
                    "Create Your Account",
                    "This account is stored locally on this device",
                ))
                .child(setup_field("Full Name", self.full_name.clone(), false))
                .child(setup_field(
                    "Account Name",
                    self.account_name.clone(),
                    false,
                ))
                .child(setup_field("Password", self.password.clone(), true))
                .child(
                    TextField::with_interaction(self.password_confirmation.clone())
                        .placeholder("Verify Password")
                        .size(TextFieldSize::Large)
                        .secure(true)
                        .on_submit(submit_callback(
                            self.full_name.clone(),
                            self.account_name.clone(),
                            self.password.clone(),
                            self.password_confirmation.clone(),
                            self.status.clone(),
                            self.created_display_name.clone(),
                            self.created_identity.clone(),
                            self.consent_prompt.clone(),
                            self.page.clone(),
                            next_request_id,
                        ))
                        .frame(CONTENT_WIDTH, 44.0),
                )
                .child(
                    Text::styled(password_notice, TextRole::Caption)
                        .alignment(TextAlignment::Center)
                        .color(Color::from_rgb_hex(0xffcf70))
                        .frame(CONTENT_WIDTH, 18.0),
                )
                .child(
                    Button::new("Create Account")
                        .style(ButtonStyle::Accent)
                        .size(ButtonSize::Large)
                        .on_click(submit)
                        .width(CONTENT_WIDTH),
                )
                .child(status_text(self.status.get()))
                .child(self.progress()),
        )
    }

    fn completed_page(
        &self,
        login_target: Option<mochi_user_platform::service_ready::Target>,
    ) -> Box<dyn View + 'static> {
        let status = self.status.clone();
        let identity = self.created_identity.get();
        let display_name = self.created_display_name.get();
        let message = if display_name.is_empty() {
            "Your account is ready.".to_owned()
        } else {
            format!("Welcome, {display_name}.")
        };
        Box::new(
            VStack::new()
                .alignment(StackAlignment::Center)
                .gap(StackGap::Large)
                .child(
                    ZStack::new()
                        .alignment(ZStackAlignment::Center)
                        .child(
                            Ellipse::new()
                                .color(EllipseColor::Custom(Color::WHITE))
                                .frame(72.0, 72.0),
                        )
                        .child(
                            Icon::new(IconName::Check)
                                .size(34.0)
                                .color(Color::from_rgb_hex(0x151518)),
                        ),
                )
                .child(Self::page_header(
                    "Setup Complete",
                    "mochiOS is ready to use",
                ))
                .child(
                    Text::styled(message, TextRole::Body)
                        .alignment(TextAlignment::Center)
                        .color(Color::WHITE),
                )
                .child(
                    Button::new("Get Started!")
                        .style(ButtonStyle::Accent)
                        .size(ButtonSize::Large)
                        .on_click(move || finish_setup(login_target, identity, &status))
                        .width(CONTENT_WIDTH),
                )
                .child(status_text(self.status.get()))
                .child(self.progress()),
        )
    }
}

struct WifiConnectionStatus {
    status: State<WifiStatus>,
    message: State<String>,
    started_at: State<Option<Instant>>,
}

impl WifiConnectionStatus {
    fn new(
        status: State<WifiStatus>,
        message: State<String>,
        started_at: State<Option<Instant>>,
    ) -> Self {
        Self {
            status,
            message,
            started_at,
        }
    }

    fn update_connection(&self, now: Instant) -> bool {
        let Some(started_at) = self.started_at.get() else {
            return false;
        };
        let elapsed = now.saturating_duration_since(started_at);
        match wifi::status() {
            Ok(current) => {
                if current != self.status.get() {
                    self.status.set(current.clone());
                }
                match connection_progress(&current, elapsed) {
                    WifiConnectionProgress::Connected => {
                        self.message.set(format!("Connected to {}.", current.ssid));
                        self.started_at.set(None);
                        false
                    }
                    WifiConnectionProgress::TimedOut if current.connected => {
                        self.message.set(
                            "Connected, but no IP address was assigned. Retry or continue."
                                .to_owned(),
                        );
                        self.started_at.set(None);
                        false
                    }
                    WifiConnectionProgress::TimedOut => {
                        self.message
                            .set("Connection failed. Check the password and try again.".to_owned());
                        self.started_at.set(None);
                        false
                    }
                    WifiConnectionProgress::Waiting => {
                        if current.connected {
                            let waiting = "Connected; waiting for an IP address...".to_owned();
                            if self.message.get() != waiting {
                                self.message.set(waiting);
                            }
                        }
                        true
                    }
                }
            }
            Err(error) if elapsed >= WIFI_CONNECT_TIMEOUT => {
                self.message
                    .set(format!("Could not confirm Wi-Fi status: {error}"));
                self.started_at.set(None);
                false
            }
            Err(_) => true,
        }
    }
}

impl View for WifiConnectionStatus {
    fn measure(&self, constraints: Constraints, _context: &mut MeasureContext<'_>) -> Size {
        constraints.constrain(Size::new(CONTENT_WIDTH, 22.0))
    }

    fn paint(&self, bounds: Rect, context: &mut PaintContext<'_>) {
        let now = Instant::now();
        let was_connecting = self.started_at.get().is_some();
        let keep_polling = self.update_connection(now);
        Text::styled(self.message.get(), TextRole::Label)
            .alignment(TextAlignment::Center)
            .color(Color::WHITE)
            .paint(bounds, context);
        if keep_polling {
            context.request_redraw_in_at(bounds, now + WIFI_STATUS_POLL_INTERVAL);
        } else if was_connecting {
            context.request_redraw_in_at(bounds, now);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WifiConnectionProgress {
    Waiting,
    Connected,
    TimedOut,
}

fn connection_progress(status: &WifiStatus, elapsed: Duration) -> WifiConnectionProgress {
    if status.connected && !status.address.is_empty() {
        WifiConnectionProgress::Connected
    } else if elapsed >= WIFI_CONNECT_TIMEOUT {
        WifiConnectionProgress::TimedOut
    } else {
        WifiConnectionProgress::Waiting
    }
}

fn progress_dot(active: bool) -> StackChild {
    Ellipse::new()
        .color(EllipseColor::Custom(if active {
            Color::WHITE
        } else {
            Color::rgba(255, 255, 255, 96)
        }))
        .frame(
            if active { 9.0 } else { 7.0 },
            if active { 9.0 } else { 7.0 },
        )
}

fn refresh_wifi(
    status: &State<WifiStatus>,
    networks: &State<Vec<WifiNetwork>>,
    message: &State<String>,
) {
    let mut current = match wifi::status() {
        Ok(current) => current,
        Err(_) => {
            status.set(WifiStatus::default());
            networks.set(Vec::new());
            message.set("Could not check Wi-Fi status.".to_owned());
            return;
        }
    };
    if !current.available {
        status.set(current);
        networks.set(Vec::new());
        message.set("No supported Wi-Fi adapter was detected.".to_owned());
        return;
    }
    if !current.enabled {
        if wifi::set_enabled(true).is_err() {
            status.set(current);
            networks.set(Vec::new());
            message.set("Could not turn on Wi-Fi. Try again.".to_owned());
            return;
        }
        if let Ok(updated) = wifi::status() {
            current = updated;
        }
    }
    status.set(current);
    match wifi::scan() {
        Ok(found) => {
            let count = found.len();
            networks.set(found);
            message.set(if count == 0 {
                "No networks found. Try moving closer to your router.".to_owned()
            } else {
                format!("Found {count} Wi-Fi networks.")
            });
        }
        Err(_) => {
            networks.set(Vec::new());
            message.set("Could not scan for networks. Try again.".to_owned());
        }
    }
}

fn qr_card(image: Option<ImageData>, title: &'static str, address: &'static str) -> StackChild {
    let qr = match image {
        Some(image) => Image::new(image)
            .content_mode(ImageContentMode::Fit)
            .frame(QR_IMAGE_SIZE, QR_IMAGE_SIZE),
        None => Text::styled(
            "QR code unavailable. please report this issue to the mochiOS team.",
            TextRole::Caption,
        )
        .alignment(TextAlignment::Center)
        .color(Color::from_rgb_hex(0x6e6e73))
        .frame(QR_IMAGE_SIZE, QR_IMAGE_SIZE),
    };
    Card::new()
        .color(RectangleColor::Custom(Color::WHITE))
        .content(
            Padding::all(18.0).content(
                VStack::new()
                    .alignment(StackAlignment::Center)
                    .gap(StackGap::ExtraSmall)
                    .child(qr)
                    .child(
                        Text::styled(title, TextRole::Label)
                            .alignment(TextAlignment::Center)
                            .color(Color::from_rgb_hex(0x151518)),
                    )
                    .child(
                        Text::styled(address, TextRole::Caption)
                            .alignment(TextAlignment::Center)
                            .color(Color::from_rgb_hex(0x6e6e73)),
                    ),
            ),
        )
        .frame(232.0, 258.0)
}

fn setup_field(
    placeholder: &'static str,
    interaction: TextFieldInteractionState,
    secure: bool,
) -> StackChild {
    TextField::with_interaction(interaction)
        .placeholder(placeholder)
        .size(TextFieldSize::Large)
        .secure(secure)
        .width(CONTENT_WIDTH)
}

fn status_text(status: String) -> StackChild {
    Text::styled(status, TextRole::Label)
        .alignment(TextAlignment::Center)
        .color(Color::WHITE)
        .frame(CONTENT_WIDTH, 22.0)
}

fn submit_callback(
    full_name: TextFieldInteractionState,
    account_name: TextFieldInteractionState,
    password: TextFieldInteractionState,
    password_confirmation: TextFieldInteractionState,
    status: State<String>,
    created_display_name: State<String>,
    created_identity: State<Option<mochi_user_platform::service_ready::SessionIdentity>>,
    consent_prompt: State<bool>,
    page: State<usize>,
    next_request_id: Rc<Cell<u64>>,
) -> impl FnMut() {
    move || {
        let display_name = full_name.value().trim().to_owned();
        let name = account_name.value().trim().to_owned();
        let mut secret = password.value();
        let mut confirmation = password_confirmation.value();

        let validation = validate_input(&display_name, &name, &secret, &confirmation);
        if let Err(message) = validation {
            status.set(message.to_owned());
            clear_string(&mut secret);
            clear_string(&mut confirmation);
            return;
        }

        status.set("Creating your account...".to_owned());
        let request_id = next_request_id.get();
        next_request_id.set(request_id.wrapping_add(4).max(1));
        let result = create_first_account(request_id, &display_name, &name, secret.as_bytes());
        clear_string(&mut secret);
        clear_string(&mut confirmation);
        password.clear();
        password_confirmation.clear();

        match result {
            Ok(identity) => {
                created_display_name.set(display_name);
                created_identity.set(Some(identity));
                status.set(String::new());
                consent_prompt.set(true);
                page.set(4);
            }
            Err(SetupError::InvalidInput) => {
                status.set("Check the account information and try again.".to_owned())
            }
            Err(SetupError::AccountAlreadyExists) => {
                status.set("An account has already been configured.".to_owned())
            }
            Err(SetupError::ServiceUnavailable) => {
                status.set("Account service is unavailable.".to_owned())
            }
            Err(SetupError::Storage(errno)) => {
                eprintln!("secure-ui: account setup storage failure errno={errno}");
                status.set("The account could not be saved.".to_owned());
            }
            Err(SetupError::Protocol) => {
                status.set("Account setup could not be completed.".to_owned())
            }
        }
    }
}

fn finish_setup(
    login_target: Option<mochi_user_platform::service_ready::Target>,
    identity: Option<mochi_user_platform::service_ready::SessionIdentity>,
    status: &State<String>,
) {
    let Some(target) = login_target else {
        status.set("The login channel is unavailable.".to_owned());
        return;
    };
    let Some(identity) = identity else {
        status.set("The account identity is unavailable.".to_owned());
        return;
    };
    match mochi_user_platform::service_ready::notify_session(target, 0, identity) {
        Ok(_) => viewkit::request_exit(),
        Err(_) => status.set("The session could not start.".to_owned()),
    }
}

fn validate_input(
    display_name: &str,
    name: &str,
    password: &str,
    confirmation: &str,
) -> Result<(), &'static str> {
    if display_name.is_empty() {
        return Err("Enter your full name.");
    }
    if name.is_empty() {
        return Err("Enter an account name.");
    }
    let mut candidate = UserRecord::regular(name, FIRST_REGULAR_UID, FIRST_REGULAR_UID);
    candidate.display_name = display_name.to_owned();
    if candidate.validate().is_err() {
        return Err(
            "Use lowercase letters, numbers, hyphens, or underscores for the account name.",
        );
    }
    if password.len() > mochios_user_protocol::MAX_PASSWORD_LEN {
        return Err("The password is too long.");
    }
    if password != confirmation {
        return Err("The passwords do not match.");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SetupError {
    InvalidInput,
    AccountAlreadyExists,
    ServiceUnavailable,
    Storage(i32),
    Protocol,
}

fn create_first_account(
    request_id: u64,
    display_name: &str,
    name: &str,
    password: &[u8],
) -> Result<mochi_user_platform::service_ready::SessionIdentity, SetupError> {
    let database = authentication::load_database(request_id).map_err(map_authentication_error)?;
    if database
        .users()
        .iter()
        .any(|user| user.uid >= FIRST_REGULAR_UID)
    {
        return Err(SetupError::AccountAlreadyExists);
    }
    let uid = database
        .next_regular_uid()
        .map_err(|_| SetupError::InvalidInput)?;
    let mut user = UserRecord::regular(name, uid, uid);
    user.display_name = display_name.to_owned();
    user.validate().map_err(|_| SetupError::InvalidInput)?;
    let encoded = user.encode().map_err(|_| SetupError::InvalidInput)?;

    let service = authentication::find_user_service().ok_or(SetupError::ServiceUnavailable)?;
    create_home(&user)?;
    let library = Path::new("/libraries/users").join(&user.name);
    if let Err(error) = create_library(&library, &user) {
        remove_home(&user);
        return Err(storage_error(error));
    }
    if let Err(error) = add_user(service, request_id.wrapping_add(1).max(1), &encoded) {
        let _ = fs::remove_dir(&library);
        remove_home(&user);
        return Err(error);
    }
    if let Err(error) = set_password(
        service,
        request_id.wrapping_add(2).max(1),
        &user.name,
        password,
    ) {
        let _ = remove_user(service, request_id.wrapping_add(3).max(1), &user.name);
        let _ = fs::remove_dir(&library);
        remove_home(&user);
        return Err(error);
    }
    Ok(mochi_user_platform::service_ready::SessionIdentity {
        uid: user.uid,
        gid: user.gid,
    })
}

fn add_user(service: u64, request_id: u64, encoded: &[u8]) -> Result<(), SetupError> {
    let request = AddUser {
        request_id,
        encoded_record: encoded,
    };
    mutate("add-user", service, request_id, |output| {
        request.encode(output)
    })
}

fn set_password(
    service: u64,
    request_id: u64,
    name: &str,
    password: &[u8],
) -> Result<(), SetupError> {
    let request = SetPassword {
        request_id,
        name,
        password,
    };
    mutate_sensitive("set-password", service, request_id, |output| {
        request.encode(output)
    })
}

fn remove_user(service: u64, request_id: u64, name: &str) -> Result<(), SetupError> {
    let request = RemoveUser { request_id, name };
    mutate("remove-user", service, request_id, |output| {
        request.encode(output)
    })
}

fn mutate(
    operation: &str,
    service: u64,
    request_id: u64,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, mochios_user_protocol::EncodeError>,
) -> Result<(), SetupError> {
    let mut request = [0u8; MAX_MESSAGE_LEN];
    let request_len = encode(&mut request).map_err(|_| SetupError::InvalidInput)?;
    call_status(operation, service, request_id, &request[..request_len])
}

fn mutate_sensitive(
    operation: &str,
    service: u64,
    request_id: u64,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, mochios_user_protocol::EncodeError>,
) -> Result<(), SetupError> {
    let mut request = zeroize::Zeroizing::new([0u8; MAX_MESSAGE_LEN]);
    let request_len = encode(&mut request[..]).map_err(|_| SetupError::InvalidInput)?;
    let result = call_status(operation, service, request_id, &request[..request_len]);
    zeroize::Zeroize::zeroize(&mut request[..request_len]);
    result
}

fn call_status(
    operation: &str,
    service: u64,
    request_id: u64,
    request: &[u8],
) -> Result<(), SetupError> {
    let mut reply = [0u8; mochios_user_protocol::STATUS_LEN];
    let reply_len =
        authentication::call(service, request, &mut reply).map_err(map_authentication_error)?;
    let status = Status::decode(&reply[..reply_len]).map_err(|_| SetupError::Protocol)?;
    if status.request_id != request_id {
        return Err(SetupError::Protocol);
    }
    if status.status == 0 {
        Ok(())
    } else {
        eprintln!(
            "secure-ui: account mutation failed operation={} status={}",
            operation, status.status
        );
        Err(SetupError::Storage(status.status))
    }
}

fn create_library(path: &Path, user: &UserRecord) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let parent = fs::symlink_metadata("/libraries/users")?;
    if !parent.is_dir() || parent.uid() != 0 || parent.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    fs::DirBuilder::new().mode(0o700).create(path)?;
    if let Err(error) = chown(path, Some(user.uid), Some(user.gid)) {
        let _ = fs::remove_dir(path);
        return Err(error);
    }
    Ok(())
}

fn create_home(user: &UserRecord) -> Result<(), SetupError> {
    let home = Path::new(&user.home);
    if let Some(parent) = home.parent() {
        fs::create_dir_all(parent).map_err(storage_error)?;
    }
    // Only a successful exclusive mkdir establishes ownership for initialization
    // and rollback. An existing home (including a symlink) must remain untouched.
    fs::create_dir(home).map_err(storage_error)?;
    for directory in HOME_DIRECTORIES {
        if let Err(error) = fs::create_dir(home.join(directory)) {
            remove_home(user);
            return Err(storage_error(error));
        }
    }
    if let Err(error) = fs::set_permissions(home, fs::Permissions::from_mode(0o700)) {
        remove_home(user);
        return Err(storage_error(error));
    }
    for directory in HOME_DIRECTORIES {
        if let Err(error) =
            fs::set_permissions(home.join(directory), fs::Permissions::from_mode(0o700))
        {
            remove_home(user);
            return Err(storage_error(error));
        }
    }
    if let Err(error) = chown(home, Some(user.uid), Some(user.gid)) {
        remove_home(user);
        return Err(storage_error(error));
    }
    for directory in HOME_DIRECTORIES {
        if let Err(error) = chown(home.join(directory), Some(user.uid), Some(user.gid)) {
            remove_home(user);
            return Err(storage_error(error));
        }
    }
    Ok(())
}

fn storage_error(error: io::Error) -> SetupError {
    SetupError::Storage(crate::storage_status::io_status(&error))
}

fn remove_home(user: &UserRecord) {
    let expected = Path::new("/home").join(&user.name);
    if Path::new(&user.home) == expected {
        for directory in HOME_DIRECTORIES.into_iter().rev() {
            let _ = fs::remove_dir(expected.join(directory));
        }
        let _ = fs::remove_dir(expected);
    }
}

fn map_authentication_error(error: AuthenticationError) -> SetupError {
    match error {
        AuthenticationError::ServiceUnavailable => SetupError::ServiceUnavailable,
        AuthenticationError::InvalidCredentials | AuthenticationError::Protocol => {
            SetupError::Protocol
        }
    }
}

fn clear_string(value: &mut String) {
    zeroize::Zeroize::zeroize(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_first_account_fields() {
        assert_eq!(
            validate_input("Alice", "alice", "password", "password"),
            Ok(())
        );
        assert_eq!(validate_input("Alice", "alice", "", ""), Ok(()));
        assert!(validate_input("Alice", "Alice", "password", "password").is_err());
        assert!(validate_input("Alice", "alice", "password", "different").is_err());
    }

    #[test]
    fn wifi_connection_waits_for_an_address_and_times_out() {
        let mut status = WifiStatus {
            available: true,
            enabled: true,
            connected: false,
            interface: "wlan0".to_owned(),
            ssid: "mochi".to_owned(),
            address: String::new(),
        };
        assert_eq!(
            connection_progress(&status, Duration::from_secs(1)),
            WifiConnectionProgress::Waiting
        );

        status.connected = true;
        assert_eq!(
            connection_progress(&status, Duration::from_secs(1)),
            WifiConnectionProgress::Waiting
        );

        status.address = "192.0.2.1".to_owned();
        assert_eq!(
            connection_progress(&status, Duration::from_secs(1)),
            WifiConnectionProgress::Connected
        );

        status.connected = false;
        status.address.clear();
        assert_eq!(
            connection_progress(&status, WIFI_CONNECT_TIMEOUT),
            WifiConnectionProgress::TimedOut
        );
    }
}
