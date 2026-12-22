# Changelog

## Unreleased

---

## [1.2.3] - 2026-12-22

### Security

- **Closed CAS and VIP 2FA login bypass.** Login detection now checks the resolved `wp-login.php` path and exact `action` parameter instead of `REQUEST_URI` substrings, disables username/email password authentication and password resets across non-VIP-Support requests, and preserves VIP's two-factor policy for VIP Support bypasses.
- **Removed fail-open ACF check.** Deleted the top-level `class_exists( 'ACF' )` early return so CAS enforcement, site restrictions, and custom-role hooks stay active when ACF Pro is missing, deactivated, or loads late.
- **Enforced access revocation and role downgrades.** Scoped `is_super_admin()` bypasses to multisite networks, switched `auth_users` NetID matching to strict comparison, synced or revoked WordPress site roles immediately on `init` and CAS login, switched active WordPress sessions when CAS signs in a different user, and validated restricted-site access directly against `auth_users` and `view_users`.
- **Hardened CAS ticket and service URL handling.** Validated and URL-encoded CAS tickets, built canonical service and login redirect URLs from `home_url()` instead of `HTTP_HOST`, and removed double `urldecode()`.
- **Extended restricted site access.** Restricted `admin-ajax.php` (with a `mu_auth_restricted_ajax_allowed` filter), `xmlrpc.php`, and direct comment submissions on non-public sites.
- **Scoped standard-role employee capabilities.** Restricted `author` and `contributor` employee/department capabilities to ownership-appropriate permissions and revoked previously over-granted capabilities.
- **Hardened custom-role admin checks.** Validated both `GET` and `POST` post ID and taxonomy parameters for `profiles_manager` and `forms_profiles_manager`, and rejected empty `admin.php` `page` requests for `gravity_forms_viewer` and `forms_profiles_manager`.

### Changed

- WordPress logout now routes active CAS users through CAS `/logout` via the `logout_redirect` filter instead of exiting inside `wp_logout`.
- CAS login now fires `wp_login` for audit logging and applies `login_redirect` when no explicit `redirect_to` URL is given.
- `MU_AUTH_ENABLE` is now parsed with `FILTER_VALIDATE_BOOLEAN` so `MU_AUTH_ENABLE=false` disables CAS as expected.

---

## [1.2.2] - 2026-12-10

### Changed

- **Access control no longer needs ACF Pro loaded.** The plugin reads Admins, Site Visibility, and View Users straight from the options ACF saves, so a missing, deactivated, or late-loading ACF no longer causes a fatal error on every page and at login. ACF Pro is still needed to edit the settings page. Saved settings are unchanged.

---

## [1.2.1] - 2026-11-30

### Changed

- **Access denied page.** Users CAS signs in but the site refuses now get a `403` page on the site itself instead of a redirect to `www.marshall.edu/?error_code=1` (or `2` when account creation fails). The page shows the NetID they signed in as and a button to sign in to CAS with a different account.

---

## [1.2.0] - 2026-11-17

### Added

- **Restricted site access.** The Site Visibility setting now restricts the front end, like 10up's Restricted Site Access. Visitors who can't see the site go to CAS and come back to the page they asked for, and REST API requests from them get a `401`. Super admins (administrators on a single site) and users with a role on the site always have access, and View Users can log in when the site allows extras.
- **Network-wide restriction.** Super admins can restrict every site in a network under Network Admin > Settings.
- Changing Site Visibility purges the site's VIP page cache.
- `mu_auth_site_visibility` and `mu_auth_restricted_request_allowed` filters.

### Changed

- CAS login now returns users to the `redirect_to` page when one is given, instead of always to the dashboard.
- Users in Auth Users who are members of a site but have no role on it, such as former View Users, now get their role when they log in.

---

## [1.1.9] - 2026-11-10

### Fixed

- **PHP 8.4 deprecation notices.** Missing `$_SERVER` values (`REQUEST_URI`, `QUERY_STRING`, `HTTP_HOST`) and `auth_users` rows without a NetID no longer pass `null` to string functions, for example during WP-CLI and cron requests. Behavior is unchanged.

### Changed

- Use `str_contains()`, `??`, and `wp_json_encode()` in place of older patterns. Behavior is unchanged.
- Corrected the text domain (`mu-auth`) and the `mu_auth_validate_cas_ticket()` return type docblock.

---

## [1.1.8] - 2026-10-13

### Added

- **VIP Support can log in without CAS.** Requests through Automattic's support proxy (VIP's `is_proxied_request()`) get the standard WordPress login. Everyone else still goes to CAS. This replaces the need for a `wp-login.php?normal` bypass, which anyone could use. Return `false` from the `mu_auth_vip_support_bypass` filter to require CAS for proxied requests too.

---

## [1.1.7] - 2026-10-05

### Fixed

- **Logout and unauthorized-user redirect loops on VIP.** The `www.marshall.edu` logout host is now an allowed redirect host. Before, `wp_safe_redirect()` fell back to `admin_url()` on other domains and sent users straight back through CAS.
- **CAS ticket validation timeout.** Validation now uses a 3s timeout. On VIP, the circuit breaker also allows 3 failures and a 20s retry window instead of the 1s default. A slow CAS response no longer causes login loops.
- **Unknown permission levels no longer grant Administrator.** An unrecognized level now maps to Editor. A super user with no `auth_users` row still gets Administrator, and the undefined-key warning is gone.
- **CAS no longer turns on in `vip dev-env`.** VIP detection now uses `marshall_is_hosted()` when it's available and otherwise skips the `local` environment.

### Changed

- **VIP forced two-factor is off for CAS logins**, because CAS already enforces MFA. Return `true` from the `mu_auth_vip_two_factor_forced` filter to keep it on.
- **Employee capabilities are granted with `wpcom_vip_add_role_caps()`** when it's available: one write per role instead of 16.

### Removed

- **Activation and deactivation hooks.** They never run for a mu-plugin or for a plugin loaded with `wpcom_vip_load_plugin()`.

---

## [1.1.6] - 2026-08-20

### Fixed

- **Evergreen login detection** — detect the `evergreen` query parameter explicitly instead of matching it anywhere in the request URL.

---

## [1.1.5] - 2026-07-27

### Added

- **WordPress VIP environment detection** — CAS authentication now auto-enables on WordPress VIP by checking for the platform-defined `VIP_GO_APP_ENVIRONMENT` constant, alongside the existing Pantheon (`PANTHEON_ENVIRONMENT`) and `MU_AUTH_ENABLE` checks. Supports running Pantheon and VIP side by side during the migration.
- **`mu_auth_enabled` filter** — the host check now lives in `mu_auth_is_enabled()` and can be overridden from a mu-plugin to force CAS on or off on a host that is not auto-detected.

---

## [1.1.2] - 2026-03-11

### Fixed

- **HTTPS detection in `mu_auth_get_service_url()`** — The function previously only checked the Pantheon-specific `HTTP_USER_AGENT_HTTPS` server header to determine the request scheme. On non-Pantheon hosts (e.g. Laravel Forge/nginx), this header is never set, causing the service URL passed to CAS to always use `http://` even when the site is served over HTTPS. CAS issues the ticket for the `http://` service URL, which triggers an HTTP→HTTPS redirect on the server before WordPress can validate the ticket, resulting in a service URL mismatch and an infinite redirect loop.

  Updated the HTTPS check to also cover standard server headers:
  - `$_SERVER['HTTPS']` — set by PHP-FPM/Apache when serving HTTPS directly
  - `$_SERVER['HTTP_X_FORWARDED_PROTO']` — set by nginx/load balancers proxying HTTPS
  - `$_SERVER['HTTP_USER_AGENT_HTTPS']` — Pantheon-specific (retained for backwards compatibility)

---

## [1.1.1] - 2026-03-10

### Added

- `README.md` with setup instructions, configuration options, and usage examples

---

## [1.1.0] - 2026-03-10

### Added

- PHPStan static analysis with `phpstan/phpstan` and `szepeviktor/phpstan-wordpress`; added `composer analyse` script
- `phpcs.xml` replacing `phpcs.xml.dist` (simplified config); updated `format`/`lint` scripts accordingly
- `CLAUDE.md` with project guidance for AI-assisted development

### Fixed

- Replaced `md5(microtime())` with `wp_generate_password()` for more secure user creation
- Added `WP_Error` and `simplexml_load_string()` failure handling in `mu_auth_validate_cas_ticket()`
- Added `allowed_redirect_hosts` filter for CAS host; enforced `wp_safe_redirect()` consistently throughout
- Replaced hardcoded super-user NetIDs with `mu_auth_super_users` filter hook to keep privileged accounts out of version control
- Fixed return type of `mu_auth_get_user_by_username()` to `WP_User|false`
- Removed extraneous `$selected_user` argument from `mu_auth_create_user()` call
- Removed invalid 4th argument from `remove_filter()` call
- Fixed undefined array key warning in `mu_auth_get_service_url()` when the service URL has no query string
