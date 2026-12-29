//! Resolve the authentication source and the prompts it needs before launch.
use super::*;

#[derive(Clone)]
pub(super) enum PromptPlan {
    Off,
    External(PathBuf),
    BuiltIn {
        program: PathBuf,
        prompts: Vec<String>,
        secret: Secret,
    },
}

impl PromptPlan {
    pub(super) fn render(self, command: &mut Command) {
        let program = match self {
            Self::Off => PathBuf::from(null_device()),
            Self::External(program) => program,
            Self::BuiltIn {
                program,
                prompts,
                secret,
            } => {
                for prompt in prompts {
                    command.env(prompt, secret.0.as_str());
                }
                program
            }
        };
        command.env("SSH_ASKPASS", program);
    }
}

impl SshConfig {
    pub(super) fn authentication(
        &self,
        host: Host<'_>,
        paths: &mut Paths<'_>,
        isolated: bool,
        set: &mut impl FnMut(&'static str, &str),
    ) -> Result<PromptPlan> {
        let (source, key) = match &self.auth {
            Auth::Default => return Ok(PromptPlan::Off),
            Auth::Password(source) => {
                set("PreferredAuthentications", "password");
                if self.user.is_none() {
                    return Err(required(Setting::User, RequiredBy::Password));
                }
                (Some(source), None)
            }
            Auth::Key { path, passphrase } => {
                let path = paths.readable(path, Setting::PrivateKey)?;
                set("PreferredAuthentications", "publickey");
                set("IdentitiesOnly", "yes");
                set("IdentityAgent", "none");
                set("IdentityFile", &quote(&path, Setting::PrivateKey)?);
                (passphrase.as_ref(), Some(path))
            }
        };
        set("NumberOfPasswordPrompts", "1");
        let secret = match source {
            None => return Ok(PromptPlan::Off),
            Some(AnswerSource::Helper(program)) => {
                let path = paths.absolute(program, Setting::Askpass)?;
                executable(&path, Setting::Askpass)?;
                return Ok(PromptPlan::External(path));
            }
            Some(AnswerSource::BuiltIn(secret)) => secret,
        };
        let needed = |by| required(Setting::Askpass, by);
        let (kind, asked) = if key.is_some() {
            (Setting::Passphrase, Setting::PrivateKey)
        } else {
            (Setting::Password, Setting::User)
        };
        secret.checked(kind)?;
        if !isolated {
            return Err(needed(RequiredBy::ConfigFile));
        }
        let program = printenv_program().ok_or_else(|| needed(RequiredBy::NoBuiltInAskpass))?;
        let prompts = if let Some(key) = key {
            passphrase_prompts(&key)?
        } else {
            let user = self
                .user
                .as_ref()
                .ok_or_else(|| required(Setting::User, RequiredBy::Password))?;
            let host = asked_host(host, &self.options).map_err(needed)?;
            vec![format!("{user}@{host}'s password: ")]
        };
        if prompts.iter().any(|prompt| prompt.contains('=')) {
            return Err(needed(RequiredBy::EqualsSign(asked)));
        }
        let leaks = |(name, _): &(String, String)| {
            ["SendEnv", "Include"]
                .iter()
                .any(|bad| name.eq_ignore_ascii_case(bad))
        };
        if let Some(index) = self.options.iter().position(leaks) {
            return Err(needed(RequiredBy::LeakingOption(index)));
        }
        Ok(PromptPlan::BuiltIn {
            program: program.into(),
            prompts,
            secret: secret.clone(),
        })
    }
}

/// The host in the question for a password: OpenSSH sshconnect2.c userauth_passwd has the
/// alias or else the host, which main in ssh.c has replaced, lowercased and made canonical.
///
/// This covers what is ordinary. What is known to depend on more, such as expansion, is
/// refused, since the login could fail with a password that is right. It does not foresee an IPv6
/// address that `ssh` leaves as it was written, since `AddressFamily` excludes it.
pub(super) fn asked_host(
    host: Host<'_>,
    options: &[(String, String)],
) -> std::result::Result<String, RequiredBy> {
    // `ssh` keeps the first of several.
    let option = |wanted: &str| {
        options
            .iter()
            .enumerate()
            .find(|(_, (name, _))| name.eq_ignore_ascii_case(wanted))
            .map(|(index, (_, value))| (Setting::OptionValue(index), value.as_str()))
    };
    // The option parser takes such a value as it stands.
    let literal = |value: &str, others: &[u8]| {
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || others.contains(&b))
    };
    let unforeseen = |setting| Err(RequiredBy::UnforeseenPrompt(setting));
    if let Some((setting, alias)) = option("HostKeyAlias") {
        if !literal(alias, b"._-[]:%") {
            return unforeseen(setting);
        }
        return Ok(alias.to_ascii_lowercase());
    }
    if let Some((setting, value)) = option("CanonicalizeHostname")
        && !["no", "false"]
            .iter()
            .any(|no| value.eq_ignore_ascii_case(no))
    {
        return unforeseen(setting);
    }
    let (setting, host) = match option("HostName") {
        // A `%` is expanded there.
        Some((setting, value)) if !literal(value, b"._-:") => return unforeseen(setting),
        Some((setting, value)) => (
            setting,
            check_host(value).map_err(|_| RequiredBy::UnforeseenPrompt(setting))?,
        ),
        None => (Setting::Host, host),
    };
    let Some((address, scope)) = host.v6 else {
        let host = host.raw;
        // `ssh` also takes the short, octal and hexadecimal forms for addresses.
        let number = |part: &str| {
            let hex = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X"));
            match hex {
                Some(digits) => !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()),
                None => !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()),
            }
        };
        if host.parse::<Ipv4Addr>().is_err()
            && host.split('.').count() <= 4
            && host.split('.').all(number)
        {
            return unforeseen(setting);
        }
        return Ok(host.to_ascii_lowercase());
    };
    if let Some((setting, family)) = option("AddressFamily")
        && !["any", "inet6"]
            .iter()
            .any(|v| family.eq_ignore_ascii_case(v))
    {
        return unforeseen(setting);
    }
    // Systems print an address with an IPv4 one at its end differently, and give the name
    // of an interface for its number.
    let segments = address.segments();
    let compatible = segments[..6] == [0; 6] && segments[6] != 0;
    let numbered = scope.is_some_and(|scope| scope.bytes().all(|b| b.is_ascii_digit()));
    if compatible || numbered {
        return unforeseen(setting);
    }
    Ok(match scope {
        Some(scope) => format!("{address}%{}", scope.to_ascii_lowercase()),
        None => address.to_string(),
    })
}

/// Mirrors OpenSSH sshconnect2.c load_identity_file, including the older byte cut.
pub(super) fn passphrase_prompts(path: &Path) -> Result<Vec<String>> {
    let path = text(path, Setting::PrivateKey)?;
    let legacy = path
        .get(..path.len().min(crate::limits::PROMPT_BYTES))
        .ok_or_else(|| Error::config(Setting::PrivateKey, SettingFault::CutByPrompt))?;
    let prompt = |name: &str| format!("Enter passphrase for key '{name}': ");
    let mut prompts = vec![prompt(legacy)];
    if legacy != path {
        prompts.push(prompt(path));
    }
    Ok(prompts)
}
