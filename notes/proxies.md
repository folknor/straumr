# Proxies: discovery, routes, logins and tunnels

Work whose fix lands in `straumr-proxy`: which proxy a target gets from variables, desktops, systems and PAC scripts, and how a connection goes through it. Older entries are in `hygiene-edge.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

# Choosing a proxy

## PXY-001 - Applications with ureq get another proxy than the rest of the family

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Two readers already disagree in one application.** `resolver.rs` takes the first occurrence, drops CGI header variables, prefers a nonblank uppercase variable on Unix, selects by scheme, preserves invalid slots and applies implicit loopback bypass. `straumr-tls/src/connector.rs::TlsConnector::agent` accepts a ureq config whose defaults have already selected one proxy. With just HTTP_PROXY set, HTTPS goes direct in an environment-only resolver and through that proxy in ureq. Invalid values, CGI, loopback and suffix matching differ too. The dependency boundary matters. TLS cannot import the proxy crate that uses TLS, and ureq does not say how its proxy was chosen. Put an explicit routing choice in the adapter API before ureq constructs defaults. Share the environment policy below both crates or do the integration above them, refusing unrepresentable per-target choices. Keep the independent subprocess comparison in `straumr-family-tests/tests/proxy_variables.rs`, which already runs the guide's table. Add empty, duplicate and mixed-case rows where the OS can represent them.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`TlsConnector::agent` consumes a ureq configuration. ureq's `Proxy::try_from_env` tries ALL, HTTPS, HTTP, uppercase before lowercase within each pair, and skips unreadable or invalid entries. Its `NoProxy` takes the first readable uppercase or lowercase value. `straumr-proxy/src/resolver.rs` and its tests implement scheme selection, CGI handling and bypass rules separately. With only HTTP_PROXY an HTTPS target can use that proxy through ureq and go direct through the workspace resolver. An invalid HTTPS_PROXY can produce a refusal in one and a fallback in the other. The guide's comparison is useful but omits the lowercase order in its ureq list.

This boundary is real. The external configuration can already have resolved a proxy by the time TLS sees it, and the workspace proxy stack depends on TLS. Put any common integration above both. Require an explicit choice of ureq discovery, supplied proxy or direct operation where the agent is assembled. Exercise the guide's examples plus conflicting case and empty values in isolated child processes using the locked dependency, without contacting external hosts. The connector doctest allows ambient discovery while `examples/https_get.rs` disables it. Make those examples agree or label both choices clearly.

## PXY-002 - Which script engine runs, and what it can see, is worked out in several places

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Backend selection is reconstructed during inspection.** `inspection.rs` repeats the engine matrix in `NATIVE`, `PORTABLE`, `settings`, `validate` and `fetches_scripts` alongside `pac/mod.rs::Engine`. Direct `Kind::Pac` checks availability but leaves `text`, `named` and `detect` false. Today those constructors also force default options, so the mismatch is largely hidden. They cannot take the builder's clock, lookup allowance or PAC tuning. A fixed system script changes bypass and fallback semantics. Build a typed plan for each source with capabilities shared by validation, TLS selection, pool policy and execution. Offer the same tuning on direct scripts. Test the plan matrix on all platforms with PAC on and off, including Windows text and macOS text.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

There are three related questions here. Each needs one answer.

* **Backend selection.** `pac/mod.rs` gives `Engine::AVAILABLE` one bit for the whole build. `Engine::evaluate` decides separately which sources get the native budget check, which go to WinHTTP, which go to CFNetwork, which go to the portable cache and which return MissingEngine. `pac/script/cache.rs::load_source` repeats the Windows exclusion as an unreachable arm. `resolver/inspection.rs` has NATIVE and PORTABLE, separate missing-engine formulas in `settings` and `Resolver::validate`, then reconstructs portable, remote and lookup use for option warnings. The missing-engine formulas agree on the supported source kinds. The single availability bit does not. On Windows without the pac feature an inline script has no engine, yet `Resolver::path_dependent` says a plain web path matters. The test matrix in `resolver/tests.rs` multiplies the script column by that same bit, so it endorses this answer. It causes unnecessary routing work. It does not make WinHTTP run text.
* **Can this target reach a script?** `Resolver::path_dependent` and `Inner::may_ask_script` each match Kind, consult `System::may_name_script` and apply the outer bypass. `Resolver::select` and `Inner::system` implement the actual gates. `SystemSettings::uses_pac` includes Unreadable. A fixed settings object with only an unreadable PAC field consequently counts as path dependent on an engine build, although execution can only return InvalidSystemSettings. A live reader genuinely can change its answer and needs a conservative prediction. `Target::shows_path` and `would_show_path` already share `in_the_open`, and both URL renderers use `shown_as`. Keep that common disclosure rule. `http.rs::HttpConnector::route` consumes the prediction for pooling, so an underestimate after a future change would matter much more than today's overestimates. The debug assertion in `Inner::ask` checks the second prediction, never the one used for pooling.
* **What will actually use an option?** `Selection::fetches_scripts` in inspection controls both the ignored-TLS warning and whether `Resolver::fetching_by` replaces the actual engine. `validate` independently computes use of tuning, helper environment, auto-logon, timeout and failure policy. For instance, on portable Unix a fixed file location marks pac_failure used. The file branch of `cache/fetch.rs::fetch` can only succeed or give a hard failure. It cannot produce the Unreachable consumed by that policy. Direct Kind::Pac does not populate the text or named flags at all. Today's direct constructors expose fewer options, which masks most of that asymmetry. On Windows with pac, a live reader really can supply text while a location always uses WinHTTP. Treat that as a union of possible requests.

Put a closed `ScriptKind` to `Backend` mapping in pac, exhaustive for each platform. For each kind have the backend expose whether it fetches through our HTTP client, uses our runtime, can return unreachable, uses helpers or takes auto-logon. Compile fixed sources once. Represent a live source by its possible kinds for inspection and compile each actual reading for execution. Make one target-specific plan operation return either an already decided route, a manual selection or the remaining ordered stages. Ask that operation for potential path use without reading settings. Keep the different URL spellings for native and portable PAC. Remove executable policy from inspection.

## PXY-003 - What a valid script location is differs by place, and known faults come out late

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Construction and inspection permit known late failures.** Empty fixed routes, unreadable environment slots and bad PAC URLs all produce a resolver. Optional inspection covers these, but even inspection misses oversized inline text rejected by `Cache::evaluate` and `PacScript::load_inline`. Windows checks literal NUL in `Session::evaluate` on the original string while inspection only parses a URL, which can encode a path NUL. Extend `a_script_location_is_never_cut_at_a_nul` to inspection. Give fixed inputs a checked constructor and dynamic snapshots a checked conversion at refresh. Use one size-checked inline type and one validated location with backend restrictions. Preserve intentional per-target errors as an explicit build policy. Test limit and limit plus one, invalid native strings and zero settings reads for static checks.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`system/mod.rs::PacSource::location_url` trims and tests presence. `Resolver::pac_url` turns absence back into an empty String. Public Location can skip even the trim. `resolver/inspection.rs::location` parses, checks schemes and conditionally checks file conversion, user information and `straumr_http::OriginHost`. `Selection::fetches_scripts` only checks scheme. `pac/wpad.rs::{scheme,leased,fetchable}` check lease syntax in stages. `cache/fetch.rs::{search,fetch}` apply the lease guard, parse again, convert file paths or send through `Request::get` and the HTTP client. `system/winhttp.rs::Session::evaluate` checks for a NUL and passes the original spelling to WinHTTP. `system/cfnetwork.rs::execute` uses CFURL creation.

These are different languages today. For example, a Windows location consisting of an ordinary HTTP URL with a trailing NUL can pass URL-based inspection after URL parsing strips the trailing control, while WinHTTP's adapter explicitly refuses the original. A syntactically parseable web URL with user information can count as fetching for TLS configuration while portable inspection rejects it. `Request::get` itself only parses the URL in `straumr-http/src/request.rs`. Later HTTP validation has its own job.

Give named input a redacted parsed location with backend-specific admission, including a native spelling when needed. Derive inspection and fetch capability from that same result. Retain a separate lease admission rule, including its stricter syntax and exclusion of files. Preserve the distinction between a lease value that is no candidate and a recognized but unusable candidate that terminates search. Rechecking a request after a redirect remains necessary.

## PXY-004 - The outcomes of a script and the permission to go on are not separate types

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Unreachable representations.** Only `pac_url` and `pac_script` construct `Kind::Pac`, with Location and Text. The `Kind::Pac(Source::Detect)` arm in `fetches_scripts` has no producer. Detection enters through `Inner::detected`. Conversely `Inner::named` needs an unreachable arm for a search that found nothing. Use separate named source and search types with distinct outcomes. Exhaustive matches enforce the distinction. Likewise `load_text` supplies a standalone timeout to cached `PacScript::load` but cached calls use `find_on` with the resolver allowance. Split the common worker from standalone waiting policy so no cached timeout looks effective.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

The public `PacSource` includes Unreadable. Internal `pac::Source` duplicates Text and Location and adds Detect. `SystemSettings` combines an auto_detect bool and an optional source. Both stages can legitimately coexist. `Kind::Pac` can internally hold Detect even though `Inner::named` treats Absent as impossible. `Inner::detected` uses a wildcard to turn every future non-route success into permission to continue.

Use an ordered plan with optional discovery, optional configured script and a manual tail. Use distinct named and search outcomes. A named request returns routes, a typed unreachable reason or a hard error. A search returns routes, absence with evidence or a hard error. Keep missing-engine behavior specific to discovery. Only a configured system location gets the configurable unreachable policy. A direct PAC resolver has no successor. Make each transition exhaustive.

## PXY-005 - Who adds the bypass for loopback depends on the order of steps

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Loopback policy depends on mutation order.** `Bypass::default` has loopback off, parsing an empty list turns it on, every dialect recognizes the removal marker, explicit configuration clears the bit, and `Inner::system` clears it again after the environment check. With NO_PROXY removing implicit loopback, public `SystemSettings::manual` on a fresh settings value can choose direct while the resolver uses its manual proxy. That distinction is intentional in composition but invisible in the argument list. Put implicit loopback at the outer selection boundary, distinguish explicit rules from implicit exceptions and test standalone, explicit, system, reversed KDE and environment overrides together.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`Bypass::default` has loopback off, `from_entries` starts it on and recognizes the override, `Resolver::explicit` turns it off, `SystemSettings::new` obtains it by parsing an empty list, and `Inner::system` clears it on the cloned settings after applying the environment. `SystemSettings::manual` uses whatever flag it receives. An empty default list and an empty parsed list give opposite answers for localhost. Standalone manual selection can differ from the resolver with the same settings and an outer override. The latter is intentional and covered by `discovery_loopback_override_reaches_system_routes`.

Separate explicit list matching from the implicit policy of the route source. Compile the override into the outer policy once, with distinct standalone, explicit and already-applied contexts. Leave explicit system exceptions after PAC. A reversed list with skipped entries must retain its special behavior. Move separator, apex, bare-name reach, local port support, glob scope and reversal out of scattered dialect predicates into an exhaustive Dialect description. Those predicates answer different questions, but a new dialect currently inherits answers from every negative test.

## PXY-006 - One snapshot of the environment is read under two rules of case

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**One snapshot has two case policies in its signature.** `ResolverBuilder::build` passes `cfg!(windows)` separately to `EnvironmentSnapshot::new` for deduplication and CGI filtering and to `environment` for selection. Both agree today. A case-folded snapshot read case-sensitively could discard the only spelling that lookup accepts. Store the policy in the snapshot or index canonical names with original spellings once. Exercise both modes in the existing injected environment tests. Keep KDE's exact-name lookup distinct. `SystemSettings::read_now` deliberately takes a fresh desktop snapshot, unlike the builder. Make both use one process snapshot constructor and restrict `vars_os` to it by textlint.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`ProxyVariable` stores a padded array sized by the longest current spelling. Its constructor accepts arbitrary text and relies on callers for length. Bind the actual spelling to the recognized key at lookup. Store the case policy in EnvironmentSnapshot instead of passing ignore_case independently to new and proxy. Keep first occurrence, uppercase preference where applicable, CGI filtering, and the distinction between the discovery snapshot and the helper process environment.

## PXY-007 - The slots for proxies are listed in many places

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Slot metadata has multiple owners.** Compare `SLOTS`, `variable`, the field triples in `Resolver::explicit`, `names_https_proxy`, `inspection::fields`, `ManualProxies::{get,set}` and `SystemSettings::covers_more_than_ftp`. The last and the environment deliberately omit FTP for different reasons. `variable(Ftp)` nevertheless returns ALL_PROXY, a branch the loop never takes. `ProxyVariable` sizes two buffers by spelling HTTPS_PROXY again and trusts its input to fit. Give the exhaustive slot enum one descriptor with field name, optional environment name and explicit accessor, derive iteration and maximum name length, and test distinct spellings, order, FTP exclusion and fallback. Keep the guide's FTP-only source selection test independent.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`target.rs::RouteSlot`, `ManualProxies` fields and get/set, `resolver.rs::names_https_proxy`, inspection's `fields`, and `SystemSettings::covers_more_than_ftp` each enumerate the manual shape. Only some force a new field to be handled. GNOME, KDE and macOS have parallel key-to-slot lists in `system/posix.rs` and `system/macos.rs`. WinInet has its own mapping above. `resolver.rs::{SLOTS,variable,environment}` and `Resolver::explicit` each know the three non-FTP inputs. Today they agree. The FTP arm of variable says ALL_PROXY but SLOTS never visits it. FTP reaches ALL_PROXY through the ordinary fallback, which is a different fact.

Give the manual table one exhaustive iterator of typed fields, with access and diagnostic names derived from it. Give each source an explicit projection to those fields, including absence of an FTP variable. Keep the POSIX preference for a reader covering more than FTP in the desktop chooser. Keep `ManualProxies::routes` as the one owner of target slot then fallback. Its treatment of unreadable as set is essential. `ResolverBuilder::build` chooses the entire environment when any slot is set, even an unreadable one. It must never merge unused slots from the desktop.

## PXY-008 - An invalid setting loses its reason and its place

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Invalidity outlives its explanation.** `environment` collapses UTF-8 and endpoint errors to the same unreadable marker and maintains a separate vector of names. `select` has to expect a matching entry. `SystemSettings::store` and `wininet::settings` discard the parse cause too. `manual` even discards the selected slot passed to its callback. A bad port and an unsupported FTP gateway from the same origin can yield the same error. Carry a redacted typed cause with each invalid slot, including source, slot, list index where known and original variable spelling. Make the invalid state require this evidence. Test that lookup and inspection agree on the chosen subject and that neither renders the value. Explicit `ConfigError` already preserves field and cause.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

Replace `Table.explicit`, `Table.invalid` and the parallel `ProxySlot::Unreadable` with a typed table origin and slots of Unset, Set(nonempty proxies) or Invalid(problem). `Resolver::select` currently relies on `expect("invalid slot")`. `environment` discards both UTF-8 and proxy parse causes, `SystemSettings::store` and WinInet discard endpoint errors, and `SystemSettings::unreadable` encodes an unknown desktop mode as a bad fallback proxy. The latter causes inspection to blame a field that may never have been present. Preserve whole-source errors and selected-field errors separately. Keep malformed slots target-specific.

## PXY-009 - A check at startup loses why the settings could not be read

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Startup checks lose the read error.** `validate_with_settings` turns every `settings()` error into `SettingsReadFailed`. A second call to learn why can run a different read, especially for immediately retried shortages. `tests/config.rs::unconditional_and_conditional_settings` pins the loss. Return the read error alongside the issues from that same read or preserve the origin and typed failure from `resolver/news.rs`. Test with a counting reader whose second answer differs.

## PXY-010 - Fields, options and problems are named by text

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`ConfigError.field`, `ConfigIssue::{Unreadable,Ignored,ZeroTimeout,SkippedBypass}` and `skipped_bypass_source` expose strings for closed choices. Use typed fields, options and the existing diagnostic bypass source or an equivalent domain enum. `InvalidSystemSettings(Origin)` loses the selected slot or script. `validate_with_settings` drops a typed read failure to SettingsReadFailed. Offer safe structured summaries from the same classification used for News. Keep raw inputs and arbitrary application errors out of Debug.

## PXY-011 - What a scheme means is spread over tables and matches

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Scheme vocabulary includes test-only claims.** `vendor_proxy_schemes` checks WinInet HTTP and HTTPS in the common table. Production WinInet selects defaults by hand in `wininet::settings` and passes WinInet to `parse_endpoint`, which consults that vocabulary only for an explicit socks prefix. Other prefixes use ProxyUrl. The WinInet HTTP and HTTPS memberships are therefore unused in production. Preserve the distinction between HTTPS as destination and HTTPS as proxy transport. Derive native defaults and canonical URL spellings from one scheme description, test through actual readers and require a reachable consumer per mapping. The gopher token still distinguishes a recognized assignment with a login from a generic authority and should not be deleted on the evidence of the ignored slot alone.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`proxy.rs::SCHEME_VOCABULARIES` is a good start. Its rows are tuples, first match wins, and the reverse direction lives in `Scheme::as_str`. `pac::parse_entry` looks up a scheme, prints it, then asks `Proxy::parse` to interpret it as a URL again. `SystemSettings::set_endpoint` maps slots to words and expects the vocabulary to cover them. `system/wininet.rs::{PROTOCOLS,entries,settings}` independently recognize keys and hard-code defaults already represented for HTTP, HTTPS and SOCKS. `system/cfnetwork.rs::routes` translates constants to words, while WinHTTP uses the numeric column. `Proxy::parse_endpoint` switches to URL vocabulary for explicit prefixes except bare socks. These answers agree for the shared cases in `proxy.rs::tests::vendor_proxy_schemes`. The test exercises the table, not every consumer.

Keep three distinct inputs. A desktop HTTPS destination key can mean an ordinary HTTP proxy, an explicit https URL means TLS to the proxy, and PAC SOCKS5 means remote resolution where URL socks5 means local. An unqualified WinInet fallback defaults to HTTP while its socks key defaults to SOCKS4. A table keyed only by destination slot would lose that distinction.

Use the approach of 80782dea. Define each canonical scheme once with its spelling and a closed protocol description such as HTTP over a Transport, SOCKS4 with a name mode, or SOCKS5 with a name mode. Generate the reverse canonical mapping and require uniqueness of each vocabulary/token pair and native number. Translate vendor keys directly to typed defaults. Parse a PAC authority with the scheme already chosen. Remove the stringify/parse round trip.

The same description should drive `Scheme::{default_port,is_socks,resolves_locally}`, the HTTPS checks in `Resolver::names_https_proxy` and `connector.rs`, protocol dispatch in `handshake.rs`, address requirements in `connector.rs::via_proxy` and `handshake/socks.rs`, and the family matches in `auth/credentials.rs` and `logins.rs`. They agree now. The wildcard port and negative SOCKS test silently classify a new scheme. Preserve the handshake's independent check that the supplied target satisfies the chosen mode. Credential rules belong to the protocol consumer.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

The scheme vocabulary in `proxy.rs` already separates spellings by source. The operational description is scattered.

* `Scheme::is_socks`, `resolves_locally`, `default_port`, `Handshake::selected`, `Credentials::check` and `logins::remembered` classify the same six variants by family, name resolution and login semantics.
* `ProxyConnector::via_proxy` selects local lookup and special-cases v4. `Socks4::new` derives whether names are possible from Socks4a, and `Socks5::new` rejects unresolved names for Socks5. `via_proxy` classifies candidate addresses with `to_canonical().is_ipv4()` while the encoders and the rejected-family logic go through `Target::ip` and `host::ip`. These agree, including mapped IPv4, as exercised by `tests/tunnel/socks.rs`.
* `ProxyConnector::reach` identifies TLS by Https and identifies a target-independent greeting by excluding both SOCKS 5 variants from ProxyReady. `Socks5::new` actually emits that greeting. `LoginPolicy::allows` independently recognizes Https for its transport requirement. `Mode::tunnels` and `provider_for` already consume the family predicate.

Use an exhaustive `Scheme::protocol()` with HTTP carrying its transport, SOCKS 4 carrying its name encoding, and SOCKS 5 carrying its resolver choice. Derive the first message's scope, usable login kind and target preparation from those variants. Make a prepared SOCKS destination give both the encoded address and the family used for retry. Keep validation at the standalone handshake boundary. A wildcard treating any future scheme as SOCKS, plaintext, remote resolution or ready after TCP currently makes those answers too easy to inherit. The registry commit's useful property here is compiler-enforced coverage. The source-specific spelling table need not become a second protocol registry.

## PXY-012 - Entries of a bypass list are kept in two lists

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`Bypass` has parallel skipped and places vectors. Store one rejected entry with its nonempty-entry index, text and typed reason. Derive reporting, comparison and inspection from it. Preserve the opt-in raw text accessor and emit only safe metadata. Make HostPattern express exact literal or DNS suffix with an explicit apex mode. The current host plus Reach permits an IP suffix internally. Keep auth allow-list semantics in `auth/policy.rs` separate.

## PXY-013 - Networks and address families are compared by two sets of rules

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Network prefixes have two validation paths.** `bypass::network` checks decimal digits, expands short IPv4 and canonicalizes mapped prefixes at 96 bits and above. Boa `isInNetEx` parses u8 directly and maps across families at comparison. A leading plus on the length passes Rust unsigned parsing but fails the bypass digit check. A mapped target is canonicalized to IPv4 for bypass, while PAC can compare it to a broad IPv6 prefix. Keep intentional dialect differences explicit in a checked prefix type. Its constructor can enforce width before `contains` subtracts bits. Test both dialects on signed lengths, zero, full width and mapped prefixes on both sides of 96.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`bypass.rs::{parse_place,network,contains}` and the `isInNetEx` entry in `pac/script.rs` separately decide family widths and mapped-address handling. Both enforce 32 and 128. Bypass canonicalizes mapped targets and converts mapped networks only at widths of at least 96. PAC maps a v4 candidate into v6 for a v6 network. Thus a v4 candidate against `::/0` matches in PAC and misses in bypass. PAC also uses integer parsing directly where bypass requires ASCII digits. Keep distinct input grammars and explicitly select family comparison semantics. Give a checked Prefix ownership of widths, mask construction and membership. The current free `contains` relies on every caller proving the subtraction valid. Legacy `isInNet` takes a mask, which need not be a prefix.

## PXY-014 - A name below localhost gets different answers from a script and from the dialer

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`host.rs::loopback` and `straumr-http/src/socket/options.rs::known_host` already use the shared HTTP-core classifier. `connector/attempt.rs` uses known_host before asking Network. `pac/script/names.rs::resolve` short-circuits only parsed IPs and otherwise goes through Runtime to `names/system.rs`. A name below localhost can therefore receive a deterministic loopback dial list and an OS-dependent PAC answer, or no PAC answer with DNS disabled. Decide explicitly whether PAC models the dialer's knowledge or the machine resolver. For the former, factor a port-free known-address operation out of known_host. For the latter, specify and test the difference. Do not force arbitrary script arguments through URL host normalization.

## PXY-015 - The identity of a proxy's address is written twice

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

Embed `ProxyAddress` in Proxy. Its derived equality and hash drive down tracking while `ProxyAddress::matches` independently compares the same three fields for configured logins and down-list checks. They agree today. One borrowed key avoids hand-maintained equality and cloning a host just to format it. Keep credentials and headers outside address equality. Use a normalized host and nonzero port in the address and Target. Preserve the original IP family for rendering and a separate canonical view for comparisons. `TargetScheme::Other(String)` publicly admits a web spelling or invalid scheme although Target construction checks it. Use a checked other scheme and project a bypass protocol key from it, retaining distinct non-web schemes even when their route slot is the same.

## PXY-016 - An address by name turns into an empty list

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`network.rs` exposes Found::ByName, then `connector/attempt.rs::lookup` turns it into an empty Vec while an empty Addresses means an error. `Dial::addresses` and `SystemNetwork::connect` must remember the inversion. Preserve ByName versus a nonempty address list through Dial. Replace needs_address with lookup purpose, needs_socket with required stream kind and trying(bool) with address coverage. Retain the port repair at the network boundary. A custom network can still return an unusable answer, so check that answer against the typed request. Preserve Term's scoped reporting for work outliving an attempt.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Attempt::lookup` erases `Found::ByName` to an empty vector and carries `needs_address` separately. The local SOCKS consumer then has an EmptyPlan branch for a list the producer already required to be nonempty. Retain ByName or a nonempty address list through dial, and return only the latter for a local SOCKS lookup. Replace `rejected_v4: Option<bool>` with a family, retain the nonzero address cap accepted by the setter, and use a typed SOCKS refusal for `AttemptProgress.refusal`, currently any Error.

# What the desktop and the system say

## PXY-017 - Helpers can speak for another session than the settings do

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Helpers and desktop settings can describe different sessions.** `system/helpers.rs` validates and filters PATH only for pinned environments. Otherwise `system/process.rs::command` searches anew, inherits the current session and secrets, accepts relative or empty search components and leaves missing PATH to the OS. A captured KDE root and later helper can belong to different users' sessions. A custom discovery environment does not isolate helpers. Require an explicit inherited or pinned launch policy, default to validated absolute search directories, surface unavailable helpers at startup and retain only selected variables where possible. Test inherited and pinned modes with isolated child processes, changed working directories, absent PATH and an unavailable locale. UTF-8 decoding cannot detect a helper that already substituted a printable character. Keep the locale overrides in the launcher and test their actual child values.

## PXY-018 - The variables for helpers have rules and a lifetime of their own

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Helper variables have a second lifetime and duplicate rule.** `checked` validates even a duplicate value before discarding it, so an invalid later value can reject an otherwise valid first value. Discovery discards later copies. Pinned values are plain OsStrings retained by Options even on platforms or plans that never launch helpers. KDE retains the entire filtered environment for future mode 4 references when KDE or no desktop is named, but wipes its values. `docs/security.md` explicitly excludes helper variables. Share first-occurrence selection, specify whether ignored entries are validated, discard unused launch configurations and use a wiped owner for retained secret values. Test duplicate invalid tails and extend `tests/wipe.rs` to owned helper storage. Copies in the child or OS cannot be guaranteed wiped by this crate.

## PXY-019 - What the exit code of a helper means is decided in several crates

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Program identity and exit policy are scattered.** `SettingsHelper::command` and its Display in `error.rs` both spell gsettings and nmcli. `posix::read_with` treats every numbered gsettings failure and every nmcli settings failure except 10 as absence. `active_proxy` matches 10 again, tries twice and synthesizes a final event with 10. `wpad::leases` accepts only 1 and 8 as absence. Diagnostics independently recognizes 8 for both queries as Debug. Thus the same nmcli failure such as 2 can yield direct routing in settings and an error for leases. Even two disappearing profiles become successful absence cached for the refresh interval. Make a query own executable, classification, retry allowance and event reason. Distinguish known absence from ambiguous failure and let a strict caller refuse the latter. Pass the classification across the diagnostics dependency boundary so it need not decode raw codes. Table-test missing, signal, 1, 2, 8, repeated 10 and partial output, including cache lifetime and level. Preserve the shared cutoff.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`read_with` knows nmcli exit 10 is exceptional, `active_proxy` recognizes the same code to restart once and reports it itself after exhaustion. `process::classify` handles other absences and events. `pac/wpad.rs::leases` deliberately uses a different nmcli exit policy. Put program, diagnostic query and exit interpretation on a typed helper query with an explicit vanished-profile outcome. Keep retry count in active profile enumeration. The program-to-origin mapping in `resolver/news.rs::failure` and program-to-query mapping in read_with should follow the query identity.

*Hygiene hunt, `shared`; in its paths `B` is `crates/straumr-base/src` and `D` is `crates/straumr-diagnostics/src`.*

**Exit status policy is split.** Proxy system/process.rs `classify` delegates which exits mean absence to each caller. System/posix.rs treats nmcli codes other than 10 as absence after success is handled. D/lib.rs separately knows that 8 is routine for both NetworkManager queries. These are different decisions about the same outcome. Keep the query-specific interpretation together, returning success, routine absence, warned absence or failure. Carry that disposition into the event with the numeric code. The log test covers 8 and 1 but bypasses classification. Exercise 0, 1, 8, 10 and no exit code through the classifier for each query. No disagreement found for 8 today.

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

proxy/src/system/posix.rs read_with singles out nmcli 10, active_proxy recognises Exit(Some(10)) to retry and emits literal 10 after the second attempt. proxy/src/pac/wpad.rs leases treats 1 and 8 as absence. diagnostics/src/lib.rs Event::level separately recognises both NetworkManager queries with 8 as service inactive. These agree about 8. The settings path accepts more codes as absence, and lease code 1 still warns. Fallback and severity are different questions. Give ProxyHelperQuery one exit decoder retaining the raw code and naming service inactive, vanished profile and other outcomes. The retry, fallback and reporting policies should consume that classification. Keep the existing log tests distinguishing GNOME 8, lease 1 and NetworkManager 8 and proxy/tests/diagnostics.rs coverage of 10.

## PXY-020 - Broken settings of GNOME, KDE and macOS turn into defaults

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**GNOME and KDE readers turn malformed fields into defaults.** `parse_gsettings` discards incomplete lines, `strings` accepts an unterminated quote and drops failed escapes, and `text` substitutes empty for no decoded string. A manual host with no readable quoted value disables a slot, while unreadable auto URL text can start WPAD. KDE `merge_kde` ignores lines without an equals sign, and a missing ProxyType acts as off. KDE mode 4 treats a non-UTF-8 exceptions variable as missing with no skipped-entry evidence. Use distinct absent, blank, malformed and parsed values, preserve field identifiers and test damaged fields alongside valid empty ones. Enforce that only explicit absence paths reach defaults.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

The macOS adapter treats a wrong-typed enable value as off in `Settings::on`, while an enabled endpoint with a wrong-typed port becomes unreadable. CF array conversion filters out unconvertible members before bypass can count them. GNOME `strings` accepts an unterminated quoted value and drops a failed escape through Option iteration. These are lossy conversions. Distinguish missing, malformed and present at the provider boundary. I did not establish which malformed shapes real providers emit.

## PXY-021 - An unknown desktop or an unusable root is passed over silently

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Desktop and root selection degrades silently.** `DesktopEnvironment::from_snapshot` treats non-UTF-8 desktop as unnamed, any named non-KDE desktop as GNOME-compatible, and drops relative XDG roots. A nonempty all-relative XDG_CONFIG_DIRS yields no shared roots, unlike empty which selects /etc/xdg. Missing absolute HOME and XDG_CONFIG_HOME means no user file. Missing files are skipped, permission failures stop the read, but `KdeSettings` loses which root failed. Represent the chosen search plan and report ignored roots and read failures by root kind and ordinal without home paths. Extend the directory table in `system/posix/tests.rs` with all-relative, mixed and invalid desktop cases and failures at each position, retaining lock short-circuiting.

## PXY-022 - A host file is opened by the text that an error shows

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**WPAD opens the display text of an error subject.** `pac/wpad.rs::read_name` calls File::open on `HostFile::to_string()`. The actual paths live in the reasons macro in `error.rs`. A wording change redirects I/O. Give HostFile a typed path in the host adapter and derive its label from that. Inject the opener into the production path and forbid opening formatted display text. Test the exact kernel, hostname and resolver paths, missing versus denied files and the BSD call. Outside the BSD list, lack of both Linux-style hostname sources yields no guesses. A short name also needs resolv.conf, ignores LOCALDOMAIN and selects only one domain. Distinguish missing host data from a completed empty search in diagnostics. The source comment promising never to reach a public suffix overstates the no-list length heuristic, as the guide acknowledges. Test the feature matrix and qualify that claim.

## PXY-023 - macOS and Windows lose parts of their settings on the way

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Native settings have other silent losses.** `system/cfnetwork.rs::value` filters failed array conversions before `macos::settings` sees ExceptionsList. A non-list also becomes empty. This loses skipped counts and shifts later indices. Non-numeric enable flags count as off and only top-level settings count. Windows `winhttp::copy` substitutes U+FFFD for malformed UTF-16 even for URL and login data. Keep per-field decode outcomes and original array positions, distinguish invalid flags from absent ones, and test malformed native values against the pure settings parsers plus native conversion fixtures. Report unsupported scoped-only settings. System defaults may intentionally differ, so selecting a different interface's policy requires a product decision.

## PXY-024 - Reading the settings of Windows ignores the time limit

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**The Windows settings read ignores its cutoff.** `SystemSettings::read_now` calls WinHTTP synchronously even with an expired cutoff. A service account lacking Internet Options yields absence on ERROR_FILE_NOT_FOUND. Other errors return the OS code. macOS already uses bounded `aside` for the analogous wait. Give Windows a bounded worker pool and preflight expiry with the same retained-permit semantics. Test an injected blocked query, late completion, missing account settings and zero budget. On non-Unix, non-Windows targets the desktop branch returns successful absence unconditionally. Make unsupported discovery visible in validation and compile-test that branch.

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`SystemSettings::read_now` explicitly ignores the cutoff on Windows for the synchronous settings call. The WinHTTP PAC callback wait is bounded separately. A custom reader also receives a cooperative deadline. A lookup allowance alone therefore supplies no hard wall-time guarantee for those reads. If a bounded caller wait is needed, use the existing aside pattern with permits retained through completion and distinct local failure reporting.

## PXY-025 - The script of a Mac is worked out twice, from two readings

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`system/macos.rs::settings` and `system/native_pac.rs::discovered` interpret both auto flags and URL presence. The former deliberately suppresses a URL under detection, the latter recovers it or chooses the well-known location. `cfnetwork::execute` reads the store again to do so. The branches complement one another for a stable store, but the settings cached and compared by News omit the detected URL, and evaluation can see a different generation. A change of that URL alone can change routing without Changed. Decode one typed Apple script selection per snapshot. Distinguish detection requested independently by the application from detection tied to an Apple snapshot. If fresh discovery per call is required, model it and report changes separately from settings refresh.

# Scripts and search

## PXY-026 - Routes from native engines are converted in two places

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Native PAC endpoint conversion is repeated.** WinHTTP and CFNetwork separately map zero to scheme default, construct a proxy and erase failure to None. Portable `parse_entry` converts the scheme back to URL text and reparses, disallowing explicit zero. `Scheme::as_str` repeats tokens from the vocabulary. Keep platform sentinel handling at the boundary, pass a typed scheme and optional port to one route constructor, and test canonical round trips, absent versus zero and all vendor SOCKS meanings. The shared `collect` already enforces the usable-route bound and initial direct rule. It gives no indication of skipped entries or truncation on successful results. Return a bounded summary to engine callers and test positions and counts without logging raw answers.

## PXY-027 - A script cannot be given all that it depends on

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**A resolver cannot supply all the inputs a standalone script can.** `PacScript::with_date_sources` injects civil time and zone. `Cache::new` takes Runtime defaults for these and DNS, even with a custom monotonic clock. `pac/prelude.js` uses Date, which can use UTC when the host zone is unavailable. `own_address` binds UDP sockets and probes 192.0.2.1 and 2001:db8::1 on port 9. A multi-interface machine can choose an unrelated source. No route silently gives loopback or an omitted family, other errors report OwnAddress. The PAC fetch client sets resolver to None independently of application dialing. Provide one portable runtime input object for dates, DNS, route probes, host data and the fetch resolver, with separate defaults where isolation matters. Require it at cache and worker construction and verify it survives restart, refresh and TLS policy replacement. Keep OS integration tests separate. Native engines control their own clock and DNS.

## PXY-028 - A failed lookup without a code counts as a name that does not exist

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**DNS uncertainty is platform dependent.** `pac/script/names/system.rs` maps a non-Unix error without a raw code to Missing, despite having no evidence of absence. Its unit test pins this for an arbitrary Other error. Unix relies partly on residual errno even outside EAI_SYSTEM. `Names::settle` caches Missing as an answered empty list, while ForNow gets a shorter pause, shortage reporting and load reconsideration. Default unclassified failures to uncertainty, preserve native evidence and test cache and diagnostic consequences as well as the code table. A test cannot prove errno behavior on every libc. Retain separate platform tests and the existing resource-exhaustion cases.

## PXY-029 - A detected script outlives the network that it is from

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**Script cache lifetime is independent of network identity.** `Cache::entry` keys all portable searches by the single `Source::Detect`. A refreshed system snapshot still asking for detection reuses the previous network's script, negative answer or failure until its own TTL, potentially indefinitely. Even a change of settings origin need not invalidate it. The named URL cache likewise reuses a URL across networks. Provide an explicit network generation or invalidation API, scope DNS and detected scripts to it, and test two generations with unchanged settings, a pending old load and infinite TTL. A shorter settings refresh alone does not enforce freshness.

## PXY-030 - Names, answers and sources of scripts are bounded in part only

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

Fixed budgets miss whole dimensions. DNS bounds entries and calls but keeps arbitrary script-supplied name strings and every address in a system answer, cloning vectors on hits. The source byte cap also precedes Latin-1 expansion. Bound input, output and retained DNS bytes and answer counts separately. Refuse overflow with typed causes, never truncate into a different route. Test exact boundaries and worker reclamation. A caller timeout only stops waiting.

## PXY-031 - Where a candidate of the search is from is an index

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

In `pac/wpad.rs`, Candidate pairs a public diagnostic index with an arbitrary String. In `cache/fetch.rs` that index variant decides which validation and response rules apply. `cache.rs::Judged` then carries an independent optional candidate beside Loaded, and `Source::failure_at` silently ignores it for other sources. Use Lease and Guess variants with private constructors, a verified guessed host or a lease location and the corresponding ordinal. Carry provenance on the loaded program and on candidate failures. Keep the strategy lazy. A lease that answers must not trigger hostname reads. The guessed-host status and undeclared non-script exceptions in `load_guessed` are deliberate differences from a named fetch. WinHTTP's download error can include a 404 where a portable named HTTP status is final. Preserve native evidence instead of pretending all backends know the status.

## PXY-032 - Entries of an answer are filtered to an option

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`pac::collect` is already a single owner of skip ordering and route count for textual, WinHTTP and CFNetwork results. Keep it. Replace Option<Route> input with a decoded entry or a redacted rejection category and position. The empty textual answer explicitly means direct, a separator-only string fails, and an empty native collection fails. These cases need distinct inputs. Return a nonempty ordered route list from selection. Validate fixed routes at construction instead of keeping an empty Vec that inspection and lookup each rediscover. A missing manual slot is a separate state from a successfully selected direct route.

## PXY-033 - Whether a result is kept is decided by a flag

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`work.rs::Allowance` measures charged work, `Cutoff` bounds a wait, and a standalone `PacScript::find_proxy` charges waiting for a turn while resolver `find_on` excludes it. These are intentional contracts. `Flight::join_then` charges only overlap and the initiating caller determines cacheability. Replace the loose whole bool going into `Says::lasts` with a budget classification captured from Allowance. Use a retention decision separate from the failure. `Loaded::Hurried` currently also means local capacity or worker failure, while settings encode the same do-not-keep result as a zero TTL. Keep their distinct success and failure TTL rules. The code already shares file and helper classification through Says.

## PXY-034 - The states of work put aside are nested options and errors

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

`aside.rs::Underway` represents not started as Ok(None), worker loss as Gone, and pending in look as Expired even when no clock was consulted. Use Poll for observation and a typed terminal state for completion, skipped start or worker loss. Keep wait expiration separate. `pac/script/names.rs::{harvest,settle,look_up}` need that distinction to retain late work. Keep missing, temporary and local DNS failures distinct. The ordering in `answer.rs` intentionally accepts an already present answer first.

## PXY-035 - The report of a wait calls any closure with its lock held

*Hygiene hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

**The report callback is constrained by convention.** `network.rs::Report::say` invokes a general closure under TermLock. `Term::drop` waits on that same lock. Today's production closure in `connector/attempt.rs::term` only updates the attempt's waiting state. A future closure ending its own term would re-enter the lock. The clock is already sampled outside, and moving the callback blindly would admit late updates. Replace the closure with a closed state transition sharing the liveness guard or a generation-checked update. Enforce with a concrete sink type and tests for late concurrent reports and nested term endings. Board already takes wakers out before waking them.

## PXY-036 - The modules of discovery depend on each other in circles

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

1. Split resolver into input compilation, target selection and a live settings store. Put EnvironmentSnapshot and the POSIX projection in a discovery input module used by both resolver and system. The current system reader reaches back into resolver for variables while resolver reaches into system to build that reader. Keep helper environment independent. Move settings expiration, Flight, ordered news and failure classification together. Keep the existing separation between shared selection and replacing only a fetching engine for TLS changes.
2. Move route slots and manual selection out of proxy.rs and target.rs into the routing domain. Keep endpoint parsing and identity together, with CONNECT header policy on the connection side. Split system/posix.rs by provider. A GNOME decoder, KDE merge and interpretation, NetworkManager profile enumeration and desktop arbitration have independent inputs and tests. Keep native FFI conversion separate from pure interpretation as the Apple code already largely does.
3. Invert the portable PAC dependency. Today WPAD search and HTTP transport live under the script cache. Fetch constructs an entire ProxyConnector with a direct Resolver, wraps HttpConnector in Unchecked and builds an HTTP client. Even a direct resolver constructs an Engine through Options. This is a construction dependency cycle, not recursive network discovery. Give PAC a direct document loader with file and HTTP implementations. Keep the special HTTP client, caller budget, TLS policy, redirect and response rules explicit. Have the loader return a document or typed transport evidence. Let search interpret it by provenance, and let the cache own sharing and expiry alone. Keep script byte limits before character conversion, including the Latin-1 fallback. A checked script input can serve both `PacScript::load_inline` and `Cache::evaluate`.
4. Split pac/script.rs into worker lifecycle, Boa program and host functions. Move metered glob matching out of bypass.rs alongside its oracle tests. It has two consumers with different budgets. Keep Names' doubt tracking, late-result settlement and reload decision together. Move network.rs beside connector attempts. It concerns dial evidence after selection, not desktop or PAC discovery. Group Board, admission, Flight and aside under work, keeping interruptible waits distinct from threads that retain permits. Separate tuning by the subsystem enforcing each limit, retaining the compile-time cross-capacity assertions.

# Logins

## PXY-037 - What goes out with a request and what a 407 means is chosen on each path

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Preemptive authorization is chosen twice.** Compare `auth/attempt.rs::initial` and `forward.rs::Admitted::authorize`. Both choose custom, cached Digest, representable Basic or no header and separately encode what was selected. CONNECT also supports a provider and can rebuild an untouched Basic request after a Digest offer. Forwarding checks `allow_basic` and fails at that point. Preserve those capabilities. Put the common choice, evidence snapshot and header in one result type before the two writers diverge. Cross-test both with the same credential, nonce and custom-header cases, including a changed offer before writing. `LoginVerdict::judge` already supplies the shared reply rule.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`auth/attempt.rs::Attempt::initial` and `forward.rs::Admitted::authorize` independently choose custom, known Digest, encodable Basic or nothing, and associate the result with different records. CONNECT additionally defers to a selected provider, which excludes forwarding. The shared cases agree in reachable configurations. Forwarding checks the raw authorization field and zips credentials with a nonce answer. CONNECT uses `has_custom_authorization` and expects credentials if it gets an answer. `Used::Header` conflates caller authorization with Basic. Today `logins::remembered` excluding caller authorization is what prevents the Basic check and credential accounting from applying to it.

The reply decision is also split. `Attempt::judge` handles custom and provider replies, then maps `LoginVerdict::judge` and its optional next step into refusal, Digest, Basic or required. `Forwarded::response` has its own no-permit classification and maps the shared result again, including the same Refused-or-Exhausted grouping and the anonymous Basic encoding error. A whole custom request receives rejection on both paths without settling the stored password. An early forwarded reply cannot prove that a header was sent. CONNECT can send a new request, whereas forwarding ends the exchange and may hand the response to the caller. These are useful distinctions to keep.

Have `auth` produce a prepared authorization with its provenance, header and nonce observation together. Give it a single reply operation returning a typed finding about the login and a possible continuation. Let CONNECT consume continuations within its request budget and let forwarding report the result without replay. Keep the final check for a concurrent Digest offer. `Connect::before_write` can rebuild an untouched head, and `Forwarded::before_write` cannot replace one already owned by HTTP. That difference is justified and is exercised by `a_concurrent_digest_challenge_stops_prepared_basic_heads`.

## PXY-038 - Fresh and remembered refusals are flags and texts at many places

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The refusal flags and wording are rebuilt at the edges.** `auth/attempt.rs` and `forward.rs` each define `REFUSED`. SOCKS and the conversion from `LoginError` spell out the same false flag. `logins.rs::REMEMBERED` and `ProxyConnector::check` both spell out true. The two Display implementations in `auth/mod.rs` and `error.rs` duplicate provider failure and denial, and describe rejection as refusal of "the login" versus "the credentials". An exchange may use a system identity. Use named fresh and remembered constructors and shared formatting for the same cause, keeping provider-specific context. Enforce through exhaustive conversion tests and a rule against constructing the flag elsewhere.

## PXY-039 - The names of the authentication fields have several owners

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Wire names have multiple owners.** `handshake/connect.rs` defines the two proxy authentication fields, `straumr-http/src/session/http1.rs` spells them directly for forwarding and `straumr-http-core/src/fields.rs` classifies literal names. CONNECT emits title case and forwarding supplies lower case, equivalent here. Keep case-insensitive comparison and any deliberate output casing in the core. Both upper crates can depend on it without a cycle. Extend the pattern of `proxy-login-status-name` to these field names. Keep independent wire fixtures and the HPACK static table as protocol evidence, with a test comparing the named fields to their table entries.

## PXY-040 - The names of the Digest algorithms are read and written by different code

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Digest algorithm names are parsed and printed by independent matches.** `auth/digest.rs::Session::pick` uppercases and accepts four spellings, with MD5 also the absent default. `answer` maps the same hash/session pairs back to four strings. They agree modulo case. Give the four supported choices one table or enum with canonical text and a default. Round-trip every entry, retaining independent mixed-case, missing and unsupported fixtures. The same function starts its secret output buffer at a literal 512 bytes. This is an allocation hint with growth, no wire limit. If tuned, name it in `tuning.rs` where the existing lint can see it, or derive capacity from the fields.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`auth/digest.rs::Session::pick` maps four case-normalized names to `(Hash, sess)`, ranks SHA-256 above MD5 with a pairwise condition and defaults an omitted name to MD5. `Session::answer` spells the four combinations independently. They agree. A new hash requires a writer arm but can be missing from recognition or preference. Give each supported algorithm one canonical spelling, hash and key mode, derive recognition and rendering from the same rows, and give the hash an exhaustive preference. Preserve first occurrence among equal choices. Keep `counting_with` keyed by nonce and `is_same` keyed by full challenge identity. They answer different questions.

## PXY-041 - The first message of NTLM is described twice

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**NTLM has two descriptions of the first message.** `auth/ntlm.rs::negotiate` writes `SIGNATURE` and little-endian message type 1. `auth/mod.rs::begins_ntlm` embeds both in a byte string used by SSPI, and its test repeats that string. Share the prefix and check the recognizer against the actual generated message, bare and wrapped, alongside the independent fixtures.

## PXY-042 - Lengths for SOCKS are proven far from where they are used

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**SOCKS length proofs travel by convention.** `auth/credentials.rs::check` enforces the two one-octet lengths and the nonempty user. `handshake/socks.rs` later converts both with `expect`, citing one constructor. `ConfiguredLogins::apply` assigns credentials separately after exact address matching. Target length relies on `host::fits_dns` limiting names to 253 bytes. I found no current public path violating those bounds. A checked wire view carrying the lengths would remove the distant assumptions. Test 255 and 256 byte fields through both explicit and default logins and retain the intentional empty-password case.

## PXY-043 - Two logins each report that there is no randomness

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Entropy failure reporting is copied.** Digest and NTLM each wrap `try_fill` with the same `EntropyUnavailable` report then map to different error types. Keep their separately injectable sources. One fallible helper can own the event and return the original random-source error. Test one event per failed draw through each path and ban direct draws elsewhere in the login modules.

## PXY-044 - What a login may use is a set of flags

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

Replace `Selected.configured`, the copied exchange flag and the boolean `uses_credentials` with an identity choice that can only name configured credentials when they exist. Combine provider selection and identity in one callback result. Bind the scheme and proof to the provider output for that step. Currently `Exchange::step` returns optional bytes and separate calls to `proof()` determine disclosure, continuation and refusal. `Plan::Step(None)` means start, `Some` means continue, and finishing reuses the same operation and discards any output. Explicit initial, continuing and final operations would let the last one return only completion or error.

Give `Auth` transitions ownership of the state they consume. `Plan::Start` requires a selected anonymous attempt, Step requires an exchange, and `carry_out` has an internal LoginPlan error for mismatches. `Connect.due`, `retry`, `Phase::Login { last }` and the active attempt encode one continuation in several places. A pending final token should itself identify the operation allowed at zero remaining bytes. A retry should carry either a fresh connection requirement or a body to drain. This removes the duplicate last flag and the possibility of Login without work.

## PXY-045 - Waiting for a login has nested options for three questions

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Logins::wait` takes `Option<Option<&Weak<dyn Helped>>>` and returns `Option<u64>`. The three requests are observe availability, acquire for a forwarded request, and acquire for a helpable attempt. A successful observation and an already proven login both produce None. Give observation and acquisition distinct results, with a held turn or proven admission for the latter. Store the turn identity and helper together in the permit. Keep entry identity in comparisons, since clearing detaches old entries and their turn numbers can recur.

## PXY-046 - A challenge can hold a token and parameters

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Challenges` has a useful field-atomic parser. Its product still allows a token and parameters together, and arbitrary string scheme comparisons persist in Basic, Digest and provider lookup. Use Bare, Token68 or nonempty Parameters and recognized scheme or extension. Keep extension names open. Preserve the distinction between skipping a malformed field during initial choice and requiring an unambiguous token during an active exchange. A typed reason for no usable offer would also let callers distinguish absent, malformed and unsupported challenges without disclosing field values.

## PXY-047 - A full login table can pass for an ordinary one

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Logins::nonces` maps every entry error to a fresh table, as it does for a login with no remembered credentials. This is used when a provider may proceed without the configured password. The later credential gate still calls admission and can fail. Represent the deferred case explicitly so a capacity error cannot silently become an ordinary private nonce history as more entry failures are added.

## PXY-048 - Failed cleanup of SSPI is not reported

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**SSPI cleanup status disappears.** `auth/sspi.rs` ignores the returns of `FreeContextBuffer`, `DeleteSecurityContext` and `FreeCredentialsHandle`, unlike the typed operation/status for acquire and step. A platform cleanup failure has no observable indication. Centralize resource release in owners and report operation and numeric status through diagnostics without replacing the primary result. Check simulated cleanup failures and single release with a Windows call adapter. The best-effort final write in `unclaimed.rs` has a different contract. It runs on abandonment with no further poll and deliberately preserves the original failure. Keep that distinction.

# Connecting through a proxy

## PXY-049 - Whether a route tunnels is asked of the application twice

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`ProxyConnector::open` calls `provider_for` inside `Mode::tunnels` when there are remembered winners and the other forward conditions allow it. `via_proxy` calls it again and `Mode::prepare` recomputes the mode. The predicate is shared, but its input is a fresh call to `LoginProvider::wants` and potentially `uses_credentials`. A stateful provider can make ordering apply a tunnel preference to a connection that forwards, or ignore one for a tunnel. A lookup of winners can also cause calls for routes never attempted. Within the attempt, `Selected` already keeps admission and handshake together. Extend that lifetime through ordering, with lazy per-candidate selection reused on first execution. Keep provider policy enforcement on direct `Ntlm::start` and `Sspi::start` calls. Those are legitimate independent entry points.

`ProxyConnector::check` and `via_proxy` separately decide that a provider using another identity can defer the configured password gate. They agree. The former also simulates the original-index boundary after a refusal with `refused` and `i > last`. `Search::failed` retains lower indices in waiting and running, even if health put them later. The common ordering rule agrees for unique indices. Give a route plan an admission requirement and give the ordered candidates a single operation for restricting them to predecessors. Preflight can use both without acquiring a turn or simulating live races. A new call to connect after check deserves its own selection.

## PXY-050 - Whether a second CONNECT fits on the connection is tracked twice

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`straumr-http-core/src/client.rs::ClientConn::poll_head` accumulates persistence across all heads, even skipped informational ones. `handshake/connect.rs` enables informational events, resets `interim_close` per request, accumulates it in `advance`, then combines it with final head persistence on 407. The close rules agree for CONNECT today. The later `is_reusable()` at ResponseEnd is a necessary final admission check. It cannot answer the earlier question while a body remains.

Expose the core's accumulated disposition at the final head, distinguishing a connection that must close from one that could be reused after draining. This lets CONNECT reject a connection-bound retry or reconnect immediately without tracking the interim sequence. Keep the end check and the tests for interim close, malformed challenge bodies and bytes belonging to the tunnel. In the same area, `Connect::needed` knows the head terminator suffix and keeps a second content-length countdown in `Retry` beside the core decoder. Give the core a conservative read bound for handoff-sensitive users. It can retain the current tiny reads for unknown framing until it can prove a larger safe bound.

## PXY-051 - The share of time for each route is computed in several places

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**The same time split has several owners.** `connector::reader`, `connector/attempt.rs::Plan::share`, `connector/search.rs::begin` and `end_early` all convert a route count to a saturated u32. The last manually divides, adds to now and calculates a remainder while the others use a duration, `Cutoff::share` or `Deadline::share`. The finite arithmetic agrees today. The choice of original versus remaining count and the clock sample are meaningful differences. A shared split operation taking an explicit sample and count could return the deadline and remainder together. Preserve an infinite deadline and keep the reader's duration classification separate. Test odd nanosecond budgets, exhausted and unlimited deadlines, and both count policies. A scoped text rule can bar fresh divisions in the search.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Search::begin` uses `Deadline::share` for the ordinary turn and `Plan::share` for a new attempt after a decisive failure. `Search::end_early` recomputes that latter division for existing attempts with `now + left / count` and a special case for NEVER. The latter two agree on the divisor and unlimited case, with different sampling times. Use one share calculation yielding the deadline and remainder at an explicit instant. Keep the ordinary turn's waiting count and `ProxyConnector::reader`'s initial health comparison share distinct.

## PXY-052 - Whether short waits have added up is decided twice

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`down::Wait::silent` decides whether a wait alone suffices or a chain is needed using FAIR_WAIT. `Running::hold_against` repeats the threshold to set the diagnostic `added_up`. They agree. Return a typed change from the down list carrying the reason for a new mark. Let the reporter translate that result directly. The separate questions in `Standing::leaves_next` and `Standing::evidence` should stay separate. The verdict tests show why a partial dial, no route, or a TLS byte can have different consequences for failover and health.

## PXY-053 - A lookup counts its time from two moments

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Lookup starts two clocks for one allowance.** In `http.rs::find`, `allowance` starts the connector budget and `within` caps the outer cutoff with a fresh full duration. The first supplies `OnRoutes.left`, the second ends the lookup. A clock advance between samples can give lookup time that the accounting clock already considers spent. Excluding pool time is intentional. Derive both cutoffs and the limiting party from one sampled start, then freeze the unused duration before pooling. Test with a clock that advances on reads, including a caller deadline between the two possible ends.

## PXY-054 - Which faults a check at startup finds depends on the entry point

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Startup checks are split by entry point.** `ProxyConnector::validate` and `validate_with_settings` add only the zero-timeout issue to resolver findings. The HTTP trait check separately calls `check_policies` for the origin and statically known HTTPS proxies. Standalone users can get a clean inspection and find out about a bad proxy policy only in `reach`. The guide correctly says that inspection calls no TLS callbacks. Offer an explicit fallible preparation step shared with the HTTP adapter, with the origin check only for consumers of origin TLS. Test a failing policy for a fixed HTTPS proxy before any dial, while keeping snapshot inspection free of callbacks. Dynamic routes and challenge-dependent credentials still need checks at use as described in `reference/error-model.md`.

## PXY-055 - Positions, starts and choices of routes are plain numbers

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

In `connector/search.rs`, `Running.index` is resolver position and `Running.order` is start order. Both are usize, as are `decided`, the keys of `tried`, elements of `waiting` and indices into `running`. A comparison in the wrong space changes which route can win or which failure is returned. Use distinct resolver and attempt IDs and carry the candidate with its mode and diagnostic place. Replace `Tunnels.through: &[bool]` parallel to routes and the `(routes, order)` argument with an ordered view of those candidates. Derive `Way.route` and `Way.place` together.

## PXY-056 - Three outcomes of reaching a proxy are pairs and flags

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Reached` and `Opened` pair a stream with optional forwarding. A forwarded proxy connection is already called a Tunnel, and standalone `tunnel` silently discards the second tuple member. Make forward and connected-to-target outcomes distinct, with the proxy login attached only to the former. Express a socket requirement through the requested handoff type instead of `Means.needs_socket`. Preserve `Unclaimed` until the recipient actually takes responsibility, especially during the origin TLS race.

## PXY-057 - A SOCKS refusal can hold a success or have two forms

*Hygiene hunt, `http-transport`; paths relative to `crates/straumr-http/`.*

`socks.rs` already derives code, text and decoding from one table per version. Its exhaustive byte test constructs only through From. Public `Other(5)` for V5 has the same code as ConnectionRefused but different equality and display, and proxy retry policy matches named variants. Unknown values can also represent success codes in a refusal type. The built-in handshake filters success and decodes canonically. Use a private byte representation with named constants or a checked unknown payload and a separate success outcome. Test canonical equality and display across all bytes and both handshake success codes. Keep independent protocol vectors. These public types are used by the proxy and are live.

*Design hunt, `http-transport`; paths relative to `crates/straumr-http/src/`.*

`socks.rs` generates known codes and meanings together, but public `Other(u8)` permits `Socks5Reply::Other(5)` alongside ConnectionRefused. They compare differently and display differently. The retry match in `straumr-proxy/src/connector.rs` also treats the named variant specially. The handshake uses canonical conversion today. There is no evidence that it produces the ambiguous representation. More surprisingly, converting 90 for v4 or 0 for v5 produces an unknown refusal for a success byte.

Use one closed version-specific decoder with success, named refusal and unknown refusal. Give unknown codes a private checked payload or store a private raw refusal and expose its classification. Generate the inverse code and meaning from the same rows, rejecting duplicate rows at compile time. The handshake should be able to extract a refusal only from the refusal branch. Keep v5 login status separate from CONNECT status. The existing all-byte test checks round trips and punctuation but treats success as unknown and never constructs a noncanonical Other directly.

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

The reply definitions in `straumr-http/src/socks.rs` even permit `Other(0)` for v5 or `Other(90)` for v4 and aliases of known codes. The wire decoders exclude successes today. A version-specific decoder returning success or a privately constructed refusal would enforce that at the type boundary.

## PXY-058 - The times in a judgement mean different things

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Judged = (Error, Phase, Duration)` uses the duration for time given in `judge` and elapsed in `given_up`. `Waiting` uses None for a missed start, zero for local allowance and a separate beyond duration for a shortened deadline. `Attempt.last` and `Waiting.beyond` are published under separate locks. Make one cutoff revision carry both values and distinguish a turn observation from terminal elapsed evidence. A driver polling on another thread can currently read between those stores. This is a representation concern, not a demonstrated incorrect verdict. Preserve the second `Attempt::accept` at handover from a helper, where time may have advanced.

## PXY-059 - The order of progress treats two branches as steps

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Reach` derives Ord and `ProgressMark::advance` takes max, though TlsAnswered and ProxyReady are mutually exclusive branches. ProxyReady sorts higher and permits failover where TlsAnswered forbids it. Model admissible transitions explicitly with a sticky peer-replied fact. Keep the per-connection notification reset on reconnect separate from attempt-wide progress. `Leg::read` marks the first byte before callbacks and `AttemptProgress::answered` also updates memory. Removing the early mark would lose evidence while another thread is judging the attempt.

## PXY-060 - Limits can be swapped, and misuse of the output side is ignored

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`Limits::new` accepts three interchangeable usize arguments. Use named head bytes, aggregate input bytes and request count with nonzero constructors. `Handshake::sent` silently saturates and advances to Flush for an oversized count, and out-of-phase `sent`, `flushed` and `reconnected` silently do nothing. In contrast `received` and `log_in` fail terminally on misuse. Let the offered write cursor validate the count and make each acknowledgement consume a matching step or return typed Misuse. Extend `tests/handshake.rs::misuse_is_an_error` to cover the output side.

## PXY-061 - Route IDs that are gone keep their lists alive

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Dead route IDs leave live lists.** `http.rs::Ways::of` stores weak IDs alongside strong route arrays, including credentials and headers. Cleanup runs only on a miss. A burst of distinct live lists followed by hits on one survivor keeps all the dead lists until a miss or connector drop. There is no connector-wide capacity independent of live IDs. This is peak retention, not indefinite growth from sequential misses with no live IDs. Have the identity or a companion held by its users own the array and intern weak references, pruning dead metadata on a bounded schedule. Preserve equality for live IDs. Extend the existing four-list test to drop all but one, perform only hits and check array release via weak references.

## PXY-062 - Whether a forwarded request was complete is decided twice

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

proxy/src/forward.rs response decides whole by comparing asked with Dispatch::Sent. proxy/src/http.rs response repeats the comparison for ProxyForward407.complete and infers rejection from the returned Error. They agree today. http/src/error.rs defines the three dispatch states. Have the forwarding turn produce a typed assessment alongside the result using the dispatch evidence and LoginVerdict it already handles. The outer adapter can release the turn, report that assessment and apply the caller's refusal policy in that order. Keep the status check for returning a 407 response distinct from credential judgement.

## PXY-063 - The connector decides, schedules and dials in one place

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`connector.rs` owns shared configuration, preflight, budgets, route preparation, local SOCKS resolution and address retries, proxy TLS setup and dialing. `Search` both schedules futures and applies precedence, health changes and reporting. Move the resolver-order boundary, turn allocation, winner selection and final failure selection into a synchronous policy object consuming typed observations. Let Search own polling, alarms, cancellation and delivery of effects. Keep the existing pure verdict functions as inputs. Move local SOCKS address iteration and refusal retention beside SOCKS target preparation. A route worker should ask for the next destination and whether a new permit is needed without knowing the numeric families or reply list.

Keep `job.rs` responsible for exclusive polling, wakeup, runtime entry and panic transfer. It currently imports a concrete login Turn while `logins.rs` defines the helper interface. A small capability for waking waiters and comparing the active grant would let the job depend only on that contract. Preserve the existing tests for a wake during polling, cancellation while out, and the original caller receiving a panic in `tests/parked.rs`. Keep `answer.rs` separate from attempt timeouts. It deliberately accepts an already available answer even when late.

## PXY-064 - Whether a login wait has ended is read off the next step

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`drive::settled` infers whether a password wait ended from the next Step and a blacklist of error variants. `Leg::heard` also queries news, past_login, and the resumed step, then decides whether to clear pending, pass the turn and restart timing. A new failure defaults to settled even if it occurs before a complete answer. Have the protocol transition emit reply completeness, login finding and turn release directly alongside its next I/O requirement, including on errors. This keeps the distinct SOCKS method, password and destination replies visible and lets the public sans-IO path and connector observe the same facts. Keep asynchronous admission and provider calls outside the parser.

`http.rs` combines path-based route interning, deadline accounting, origin TLS, forwarding callbacks and error translation. Separate the routed connector and route ID lifetime from the forwarding adapter. Move the latter beside `forward.rs` with a small interface to the shared login owner. Keep the HTTP client responsible for request method, absolute target and delivery progress. The proxy should not have to rediscover those from a duplex wrapper.

## PXY-065 - Errors know neither their stage nor their domain

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`error.rs` houses the failures of settings helpers, files, PAC, dialing, handshakes and provider operations plus presentation. Split the payloads by producing domain. `connector/report.rs::selection_failure` can currently receive any Error and falls back to Internal. `route_failure` can return None for a long list of impossible stages. `http.rs::stage` defaults to Connector while `http_kind`, `http_error`, `Error::tls` and `Error::io_kind` project different parts of the same failure. Use stage-specific failure types feeding a public sum and a shared description of peer, step and cause. Keep distinct mappings to HTTP, I/O and diagnostics, which have different vocabularies. Preserve the opaque boundary for a provider's nested connection error and the explicit transport provenance from `proxy_tls::Wire`.

The SOCKS handshake depends on the HTTP client for its reply vocabulary, while that client needs to report SOCKS failures without depending on the proxy connector. Put the small versioned protocol vocabulary in a lower shared transport module or crate. Keep retry policy with the proxy. Similarly use `straumr-time` directly for clock primitives where HTTP supplies only a re-export. This would leave the wire core depending on HTTP grammar for CONNECT and free of HTTP client policy for SOCKS.
