<?php
/**
 * Plugin Name:     MU Auth
 * Plugin URI:      https://www.marshall.edu
 * Description:     Marshall University SSO authentication for WordPress
 * Author:          Christopher McComas
 * Author URI:      https://www.marshall.edu
 * Version:         1.2.3
 *
 * @package         MU_Auth
 */

// Define constants.
const MUCASAUTH_CAS_HOST                = 'https://auth.marshall.edu';
const MUCASAUTH_CAS_PATH                = '/cas';
const MUCASAUTH_LOGOUT_REDIRECT_URL     = 'https://www.marshall.edu';
const MUCASAUTH_CAS_ATTRIBUTE_GROUPS    = 'groups';
const MUCASAUTH_CAS_ATTRIBUTE_FIRSTNAME = 'firstname';
const MUCASAUTH_CAS_ATTRIBUTE_LASTNAME  = 'lastname';
const MUCASAUTH_CAS_ATTRIBUTE_EMAIL     = 'email';

/**
 * Allow redirects to the CAS host and the logout redirect host.
 *
 * Without the logout host, wp_safe_redirect() falls back to admin_url() on any
 * other domain, which sends logged-out users back through CAS.
 *
 * @param string[] $hosts Allowed redirect hosts.
 * @return string[]
 */
function mu_auth_allowed_redirect_hosts( $hosts ) {
	$hosts[] = wp_parse_url( MUCASAUTH_CAS_HOST, PHP_URL_HOST );
	$hosts[] = wp_parse_url( MUCASAUTH_LOGOUT_REDIRECT_URL, PHP_URL_HOST );
	return $hosts;
}
add_filter( 'allowed_redirect_hosts', 'mu_auth_allowed_redirect_hosts' );

require plugin_dir_path( __FILE__ ) . '/acf-fields.php';
require plugin_dir_path( __FILE__ ) . '/mu-auth-admin.php';

/**
 * Redirect the user after logging out.
 *
 * When CAS is active for the request, send the user through CAS logout so the
 * SSO session does not silently re-authenticate the next visitor on a shared
 * machine. Uses logout_redirect instead of exiting inside wp_logout so other
 * logout and audit hooks still run.
 *
 * @return string The logout redirect URL.
 */
function mu_auth_logout_redirect() {
	if ( mu_auth_is_enabled() && ! mu_auth_is_vip_support_request() ) {
		return MUCASAUTH_CAS_HOST . MUCASAUTH_CAS_PATH . '/logout?service=' . rawurlencode( MUCASAUTH_LOGOUT_REDIRECT_URL );
	}

	return MUCASAUTH_LOGOUT_REDIRECT_URL;
}
add_filter( 'logout_redirect', 'mu_auth_logout_redirect' );

/**
 * Check if the current URL is the WordPress login page.
 *
 * @return boolean
 */
function mu_auth_is_wordpress_admin_login() {
	global $pagenow;

	$request_uri        = sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ?? '' ) );
	$request_path       = (string) wp_parse_url( $request_uri, PHP_URL_PATH );
	$is_login_page      = 'wp-login.php' === $pagenow || 'wp-login.php' === basename( $request_path );
	$is_evergreen_login = array_key_exists( 'evergreen', $_GET ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended

	if ( ! $is_login_page && ! $is_evergreen_login ) {
		return false;
	}

	// Only skip CAS for exact logout and postpass actions; substring checks on
	// REQUEST_URI can be bypassed with unrelated query parameters or POST action overrides.
	$allowed_actions = array( 'logout', 'postpass' );
	$request_action  = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? wp_unslash( $_REQUEST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	$get_action      = isset( $_GET['action'] ) && is_string( $_GET['action'] ) ? wp_unslash( $_GET['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	$post_action     = isset( $_POST['action'] ) && is_string( $_POST['action'] ) ? wp_unslash( $_POST['action'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized

	$is_allowed_action = in_array( $request_action, $allowed_actions, true )
		&& ( ! isset( $_GET['action'] ) || $get_action === $request_action ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		&& ( ! isset( $_POST['action'] ) || $post_action === $request_action ); // phpcs:ignore WordPress.Security.NonceVerification.Missing

	return ! $is_allowed_action;
}

/**
 * Convert permissions level to appropriate WordPress role.
 *
 * @param string $permissions_level The permissions level from ACF.
 * @return string The WordPress role name.
 */
function mu_auth_get_role_from_permissions_level( $permissions_level ) {
	$role_mapping = array(
		'Administrator'    => 'administrator',
		'Editor'           => 'editor',
		'Forms'            => 'gravity_forms_viewer',
		'Profiles'         => 'profiles_manager',
		'Forms & Profiles' => 'forms_profiles_manager',
	);

	return $role_mapping[ $permissions_level ] ?? 'editor';
}

/**
 * Get the role to assign a user on this site.
 *
 * Users listed in the auth_users field get the role for their permissions level.
 * Super users with no auth_users row get Administrator. Anyone else falls back to
 * Editor rather than silently receiving Administrator.
 *
 * @param array $selected_user The matching auth_users row, or an empty array.
 * @param bool  $is_super_user Whether the user is in the mu_auth_super_users list.
 * @return string The WordPress role name.
 */
function mu_auth_get_role_for_user( $selected_user, $is_super_user ) {
	$permissions_level = $selected_user['permissions_level'] ?? '';

	if ( $permissions_level ) {
		return mu_auth_get_role_from_permissions_level( $permissions_level );
	}

	return $is_super_user ? 'administrator' : 'editor';
}

/**
 * Check whether a user is a multisite network super admin.
 *
 * On single-site installs WordPress's is_super_admin() returns true for every
 * administrator, which would prevent removing an administrator from auth_users.
 *
 * @param int|false $user_id Optional user ID. Defaults to current user.
 * @return bool
 */
function mu_auth_is_network_super_admin( $user_id = false ) {
	return is_multisite() && is_super_admin( $user_id );
}

/**
 * Determine a user's access level on the current site.
 *
 * @param string        $username The MU Net ID.
 * @param WP_User|false $user     Optional WordPress user object.
 * @return array{
 *     allowed: bool,
 *     is_super_user: bool,
 *     is_network_super_admin: bool,
 *     is_view_user: bool,
 *     role: string,
 * }
 */
function mu_auth_get_user_site_access( $username, $user = false ) {
	$username               = trim( $username );
	$site_access_allowed    = false;
	$is_network_super_admin = $user instanceof WP_User && mu_auth_is_network_super_admin( $user->ID );

	/**
	 * Filters the list of MU Net IDs that bypass per-site access control checks.
	 * Define this in a private config (e.g. wp-config.php via add_filter) rather
	 * than in this file so NetIDs are not stored in version control.
	 *
	 * @param string[] $supers Array of MU Net IDs.
	 */
	$supers        = apply_filters( 'mu_auth_super_users', array() );
	$is_super_user = '' !== $username && in_array( $username, $supers, true );

	if ( $is_super_user || $is_network_super_admin ) {
		$site_access_allowed = true;
	}

	$selected_user = array();

	if ( '' !== $username ) {
		foreach ( mu_auth_get_option_rows( 'auth_users', array( 'munet', 'permissions_level' ) ) as $site_user ) {
			$munet = trim( $site_user['munet'] );
			if ( '' !== $munet && $username === $munet ) {
				$site_access_allowed = true;
				$selected_user       = $site_user;
			}
		}
	}

	// View users of a restricted site can log in to see it, but get no role on it.
	$is_view_user = ! $site_access_allowed
		&& '' !== $username
		&& 'extras' === mu_auth_get_site_visibility()
		&& mu_auth_is_view_user( $username );

	if ( $is_view_user ) {
		$site_access_allowed = true;
	}

	$role = '';
	if ( $site_access_allowed && ! $is_view_user && ! $is_network_super_admin ) {
		$role = mu_auth_get_role_for_user( $selected_user, $is_super_user );
	}

	return array(
		'allowed'                => $site_access_allowed,
		'is_super_user'          => $is_super_user,
		'is_network_super_admin' => $is_network_super_admin,
		'is_view_user'           => $is_view_user,
		'role'                   => $role,
	);
}

/**
 * Remove a user's role on the current site and refresh their in-memory capabilities.
 *
 * @param WP_User $user The WordPress user.
 * @return void
 */
function mu_auth_revoke_user_site_role( $user ) {
	if ( empty( $user->roles ) && empty( $user->caps ) ) {
		return;
	}

	if ( is_multisite() ) {
		remove_user_from_blog( $user->ID, get_current_blog_id() );
		$user->for_site( get_current_blog_id() );
	} else {
		$user->remove_all_caps();
	}
}

/**
 * Sync a user's WordPress role on the current site with their configured access.
 *
 * Upgrades, downgrades, or revokes existing site roles so changes to auth_users
 * take effect immediately rather than leaving stale WordPress roles behind.
 *
 * @param WP_User $user              The WordPress user.
 * @param array{
 *     allowed: bool,
 *     is_super_user: bool,
 *     is_network_super_admin: bool,
 *     is_view_user: bool,
 *     role: string,
 * }              $access            Access array from mu_auth_get_user_site_access().
 * @param bool    $assign_if_missing Whether to assign a role when the user has none yet.
 * @return void
 */
function mu_auth_sync_user_site_role( $user, $access, $assign_if_missing = true ) {
	if ( $access['is_network_super_admin'] ) {
		return;
	}

	if ( ! $access['allowed'] || $access['is_view_user'] ) {
		mu_auth_revoke_user_site_role( $user );
		return;
	}

	if ( empty( $user->roles ) && ! $assign_if_missing ) {
		return;
	}

	if ( array_values( $user->roles ) !== array( $access['role'] ) ) {
		if ( is_multisite() ) {
			add_user_to_blog( get_current_blog_id(), $user->ID, $access['role'] );
			$user->for_site( get_current_blog_id() );
		} else {
			$user->set_role( $access['role'] );
		}
	}
}

/**
 * Login the user via CAS.
 *
 * @return void
 */
function mu_auth_login_user() {
	// Authenticate the user via CAS.
	$auth_data = mu_auth_authenticate();

	// Get username/MUNet to use below.
	$user   = mu_auth_get_user_by_username( $auth_data['user'] );
	$access = mu_auth_get_user_site_access( $auth_data['user'], $user );

	if ( ! $access['allowed'] ) {
		if ( $user instanceof WP_User ) {
			mu_auth_revoke_user_site_role( $user );
		}

		mu_auth_deny_access( $auth_data['user'], 'not_authorized' );
	}

	// If no WordPress user is found, create a new WordPress user.
	if ( ! $user ) {
		$attributes = $auth_data['attributes'];
		$first_name = isset( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_FIRSTNAME ] ) && is_scalar( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_FIRSTNAME ] ) ? (string) $attributes[ MUCASAUTH_CAS_ATTRIBUTE_FIRSTNAME ] : '';
		$last_name  = isset( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_LASTNAME ] ) && is_scalar( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_LASTNAME ] ) ? (string) $attributes[ MUCASAUTH_CAS_ATTRIBUTE_LASTNAME ] : '';
		$email      = isset( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_EMAIL ] ) && is_scalar( $attributes[ MUCASAUTH_CAS_ATTRIBUTE_EMAIL ] ) ? (string) $attributes[ MUCASAUTH_CAS_ATTRIBUTE_EMAIL ] : '';

		$user = mu_auth_create_user(
			$auth_data['user'],
			$first_name,
			$last_name,
			$email,
			$access['role'],
		);

		// Check for valid created WordPress user.
		if ( ! $user ) {
			mu_auth_deny_access( $auth_data['user'], 'user_creation_failed' );
		}
	}

	// Sync the user's site role (assigns, upgrades, downgrades, or revokes for view users).
	mu_auth_sync_user_site_role( $user, $access, true );

	// Return to the page that sent the user to log in, such as a restricted page.
	$redirect_to = isset( $_GET['redirect_to'] ) ? wp_validate_redirect( sanitize_url( wp_unslash( $_GET['redirect_to'] ) ), '' ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

	// Login WordPress user if needed (or switch session when CAS signed in a different user).
	if ( ! is_user_logged_in() || get_current_user_id() !== $user->ID ) {
		wp_clear_auth_cookie();
		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID );

		/** This action is documented in wp-includes/user.php */
		do_action( 'wp_login', $user->user_login, $user );
	}

	// Redirect to dashboard for blog/site, or the front end for view users.
	if ( ! $redirect_to ) {
		$default_redirect = $access['is_view_user'] ? home_url( '/' ) : get_dashboard_url();

		/** This filter is documented in wp-login.php */
		$filtered_redirect = apply_filters( 'login_redirect', $default_redirect, '', $user );
		$redirect_to       = wp_validate_redirect( $filtered_redirect, $default_redirect );
	}

	wp_safe_redirect( $redirect_to );
	exit;
}

/**
 * Show an access denied page to a user CAS signed in but this site refused.
 *
 * Stays on the site with a 403 so the user sees which account was refused and
 * how to sign in to CAS with a different account.
 *
 * @param string $netid  The NetID CAS signed in.
 * @param string $reason 'not_authorized' or 'user_creation_failed'.
 * @return never
 */
function mu_auth_deny_access( $netid, $reason ) {
	$site_name   = get_bloginfo( 'name' );
	$redirect_to = isset( $_GET['redirect_to'] ) ? wp_validate_redirect( sanitize_url( wp_unslash( $_GET['redirect_to'] ) ), '' ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
	$switch_url  = MUCASAUTH_CAS_HOST . MUCASAUTH_CAS_PATH . '/logout?service=' . rawurlencode( wp_login_url( $redirect_to ) );

	if ( 'user_creation_failed' === $reason ) {
		/* translators: 1: NetID, 2: site name. */
		$problem = __( 'You signed in as <strong>%1$s</strong>, but we couldn\'t set up your account on <strong>%2$s</strong>. This is a problem on our end, not with your account.', 'mu-auth' );
	} else {
		/* translators: 1: NetID, 2: site name. */
		$problem = __( 'You signed in as <strong>%1$s</strong>, but that account doesn\'t have access to <strong>%2$s</strong>.', 'mu-auth' );
	}

	$message  = '<h1>' . esc_html__( 'Access denied', 'mu-auth' ) . '</h1>';
	$message .= '<p>' . sprintf( wp_kses( $problem, array( 'strong' => array() ) ), esc_html( $netid ), esc_html( $site_name ) ) . '</p>';

	if ( 'user_creation_failed' === $reason ) {
		$message .= '<p>' . esc_html__( 'Please try again later. If this keeps happening, contact the person who manages this site.', 'mu-auth' ) . '</p>';
	} else {
		$message .= '<p>' . esc_html__( 'If you need access, contact the person who manages this site.', 'mu-auth' ) . '</p>';
	}

	$message .= '<p><a class="button" href="' . esc_url( $switch_url ) . '">' . esc_html__( 'Sign in with a different account', 'mu-auth' ) . '</a></p>';

	wp_die(
		$message, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
		esc_html__( 'Access denied', 'mu-auth' ),
		array( 'response' => 403 )
	);
}

/**
 * Create a new WordPress user.
 *
 * @param string $username The username of the user.
 * @param string $first_name The user's first name.
 * @param string $last_name The user's last name.
 * @param string $email The user's email address.
 * @param string $role The role of the user.
 *
 * @return WP_User|boolean
 */
function mu_auth_create_user( $username, $first_name, $last_name, $email, $role ) {
	$user_data = array(
		'user_pass'     => wp_generate_password( 32 ),
		'user_login'    => $username,
		'user_nicename' => $username,
		'user_email'    => $email,
		'display_name'  => $first_name . ' ' . $last_name,
		'first_name'    => $first_name,
		'last_name'     => $last_name,
		'role'          => $role,
	);

	$user = wp_insert_user( $user_data );

	if ( is_wp_error( $user ) ) {
		return false;
	}

	return new \WP_User( $user );
}

/**
 * Get the user by username.
 *
 * @param string $username The username of the user.
 *
 * @return WP_User|false
 */
function mu_auth_get_user_by_username( $username ) {
	return get_user_by( 'login', $username );
}

/**
 * Authenticate the user via CAS.
 *
 * @return array{user: string, attributes: array<string, mixed>}
 */
function mu_auth_authenticate() {
	if ( ! mu_auth_is_ticket_present() ) {
		$login_url = mu_auth_get_login_url( MUCASAUTH_CAS_HOST, MUCASAUTH_CAS_PATH );
		wp_safe_redirect( $login_url );
		exit;
	}

	$ticket = mu_auth_get_ticket();

	if ( ! $ticket ) {
		$login_url = mu_auth_get_login_url( MUCASAUTH_CAS_HOST, MUCASAUTH_CAS_PATH );
		wp_safe_redirect( $login_url );
		exit;
	}

	$cas_response = (object) mu_auth_validate_cas_ticket( MUCASAUTH_CAS_HOST, MUCASAUTH_CAS_PATH, $ticket );

	if (
		! isset( $cas_response->authenticationSuccess->user ) // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		|| ! is_string( $cas_response->authenticationSuccess->user ) // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		|| '' === trim( $cas_response->authenticationSuccess->user ) // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	) {
		$login_url = mu_auth_get_login_url( MUCASAUTH_CAS_HOST, MUCASAUTH_CAS_PATH );
		wp_safe_redirect( $login_url );
		exit;
	}

	$raw_attributes = $cas_response->authenticationSuccess->attributes ?? array(); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	$attributes     = json_decode( (string) wp_json_encode( $raw_attributes ), true );

	return array(
		'user'       => trim( $cas_response->authenticationSuccess->user ), // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		'attributes' => is_array( $attributes ) ? $attributes : array(),
	);
}

/**
 * Validate the CAS ticket.
 *
 * @param string $cas_host The CAS host.
 * @param string $cas_path The CAS path.
 * @param string $ticket The CAS ticket.
 * @return object|array Decoded CAS response object, or an empty array on failure.
 */
function mu_auth_validate_cas_ticket( $cas_host, $cas_path, $ticket ) {
	$validation_url = mu_auth_get_validation_url( $cas_host, $cas_path, $ticket );
	if ( function_exists( 'vip_safe_wp_remote_get' ) ) {
		// VIP's defaults (1s timeout, breaker after 3 failures) cause login loops
		// when CAS is slow. Allow 3s, 3 failures, and a 20s retry window.
		$data = vip_safe_wp_remote_get( $validation_url, '', 3, 3, 20 );
	} else {
		// Keep the plugin functional outside WordPress VIP environments.
		$data = wp_remote_get( $validation_url, array( 'timeout' => 3 ) ); // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.wp_remote_get_wp_remote_get
	}

	if ( is_wp_error( $data ) ) {
		return array();
	}

	$xml = simplexml_load_string( wp_remote_retrieve_body( $data ) );

	if ( false === $xml ) {
		return array();
	}

	$xml = $xml->children( 'http://www.yale.edu/tp/cas' );

	$json = wp_json_encode( $xml );

	return json_decode( $json, false );
}

/**
 * Get the validation URL.
 *
 * @param string $cas_host The CAS host.
 * @param string $cas_path The CAS path.
 * @param string $ticket The CAS ticket.
 * @return string
 */
function mu_auth_get_validation_url( $cas_host, $cas_path, $ticket ) {
	$service_url = mu_auth_get_service_url_without_ticket();
	return trim( $cas_host, '/' ) . $cas_path . '/p3/serviceValidate?service=' . $service_url . '&ticket=' . rawurlencode( $ticket );
}

/**
 * Get the ticket from the query string.
 *
 * @return string|false
 */
function mu_auth_get_ticket() {
	$raw_query = isset( $_SERVER['QUERY_STRING'] ) && is_string( $_SERVER['QUERY_STRING'] ) ? wp_unslash( $_SERVER['QUERY_STRING'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	parse_str( $raw_query, $query_string_parts );

	if ( ! isset( $query_string_parts['ticket'] ) || ! is_string( $query_string_parts['ticket'] ) ) {
		return false;
	}

	$ticket = trim( $query_string_parts['ticket'] );

	if ( '' === $ticket || ! preg_match( '/^[A-Za-z0-9._-]+$/', $ticket ) ) {
		return false;
	}

	return $ticket;
}

/**
 * Check if a valid ticket parameter is present in the query string.
 *
 * @return boolean
 */
function mu_auth_is_ticket_present() {
	return false !== mu_auth_get_ticket();
}

/**
 * Build the current request URL using the canonical WordPress site origin.
 *
 * Uses home_url()'s scheme, host, and port instead of $_SERVER['HTTP_HOST'] or
 * proxy headers so untrusted Host headers cannot poison CAS service or login
 * redirect URLs, and rebuilds query parameters without double urldecode().
 *
 * @param bool $strip_ticket Whether to remove the CAS ticket query parameter.
 * @return string
 */
function mu_auth_get_current_url( $strip_ticket = false ) {
	$home_parts = wp_parse_url( home_url() );
	$scheme     = is_array( $home_parts ) && ! empty( $home_parts['scheme'] ) ? $home_parts['scheme'] : ( is_ssl() ? 'https' : 'http' );
	$host       = is_array( $home_parts ) && ! empty( $home_parts['host'] ) ? $home_parts['host'] : '';
	$port       = is_array( $home_parts ) && ! empty( $home_parts['port'] ) ? ':' . $home_parts['port'] : '';

	$request_uri   = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
	$request_parts = wp_parse_url( 'http://placeholder.invalid/' . ltrim( $request_uri, '/' ) );
	$path          = is_array( $request_parts ) && ! empty( $request_parts['path'] ) ? '/' . ltrim( $request_parts['path'], '/' ) : '/';
	$query_string  = '';

	if ( is_array( $request_parts ) && ! empty( $request_parts['query'] ) ) {
		parse_str( $request_parts['query'], $query_params );

		if ( $strip_ticket ) {
			unset( $query_params['ticket'] );
		}

		if ( ! empty( $query_params ) ) {
			$query_string = '?' . http_build_query( $query_params, '', '&', PHP_QUERY_RFC3986 );
		}
	}

	return $scheme . '://' . $host . $port . $path . $query_string;
}

/**
 * Get the service URL.
 *
 * @return string
 */
function mu_auth_get_service_url() {
	return rawurlencode( mu_auth_get_current_url( false ) );
}

/**
 * Get the login URL.
 *
 * @param string $cas_host The CAS host.
 * @param string $cas_path The CAS path.
 * @return string
 */
function mu_auth_get_login_url( $cas_host, $cas_path ) {
	$service_url = mu_auth_get_service_url_without_ticket();
	return trim( $cas_host, '/' ) . $cas_path . '/login?service=' . $service_url;
}

/**
 * Get the service URL without the ticket.
 *
 * @return string
 */
function mu_auth_get_service_url_without_ticket() {
	return rawurlencode( mu_auth_get_current_url( true ) );
}

/**
 * Disable local password authentication and password resets when CAS is active.
 *
 * Runs on every non-VIP-Support request so password logins cannot bypass CAS
 * through wp-login.php query tricks or xmlrpc.php.
 *
 * @return void
 */
function mu_auth_disable_password_auth() {
	if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || mu_auth_is_vip_support_request() ) {
		return;
	}

	remove_filter( 'authenticate', 'wp_authenticate_username_password', 20 );
	remove_filter( 'authenticate', 'wp_authenticate_email_password', 20 );
	add_filter( 'allow_password_reset', '__return_false' );
}

/**
 * Check if user is logged in, if not log the user in.
 *
 * @return void
 */
function mu_auth_check_login() {
	if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
		return;
	}

	// Let VIP Support through to the standard WordPress login.
	if ( mu_auth_is_vip_support_request() ) {
		return;
	}

	if ( is_user_logged_in() ) {
		$current_user = wp_get_current_user();
		$access       = mu_auth_get_user_site_access( $current_user->user_login, $current_user );

		// Sync or revoke stale roles on every request; only assign a missing role on wp-admin.
		mu_auth_sync_user_site_role( $current_user, $access, is_admin() );

		if ( is_admin() ) {
			if ( $access['allowed'] && ! $access['is_view_user'] ) {
				return;
			}

			if ( ! wp_doing_ajax() ) {
				mu_auth_deny_access( $current_user->user_login, 'not_authorized' );
			}

			return;
		}
	}

	// Check for WordPress login page.
	if ( mu_auth_is_wordpress_admin_login() ) {
		// Log User In.
		mu_auth_login_user();
	}
}

/**
 * Check whether this request is running on a hosted WordPress VIP environment.
 *
 * Uses marshall_is_hosted() when the VIP repo provides it. Otherwise checks
 * VIP_GO_APP_ENVIRONMENT and skips 'local', which vip dev-env also defines.
 *
 * @return bool
 */
function mu_auth_is_vip_hosted() {
	if ( function_exists( 'marshall_is_hosted' ) ) {
		return (bool) marshall_is_hosted();
	}

	return defined( 'VIP_GO_APP_ENVIRONMENT' ) && 'local' !== VIP_GO_APP_ENVIRONMENT;
}

/**
 * Check whether this request came through the WordPress VIP support proxy.
 *
 * VIP's is_proxied_request() is only true for requests routed through
 * Automattic's proxy servers, so VIP Support can use the standard WordPress
 * login without a guessable query parameter like ?normal.
 *
 * @return bool
 */
function mu_auth_is_vip_support_request() {
	$is_proxied = function_exists( 'is_proxied_request' ) && is_proxied_request();

	/**
	 * Filters whether the request bypasses CAS for VIP Support.
	 *
	 * Return false to require CAS for proxied requests too.
	 *
	 * @param bool $is_proxied Whether the request came through the VIP proxy.
	 */
	return (bool) apply_filters( 'mu_auth_vip_support_bypass', $is_proxied );
}

/**
 * Determine whether CAS authentication should be active.
 *
 * Auto-enables on hosted WordPress VIP environments (not vip dev-env) and on
 * Pantheon (which exposes PANTHEON_ENVIRONMENT in the environment), or anywhere
 * MU_AUTH_ENABLE is set.
 *
 * @return bool
 */
function mu_auth_is_enabled() {
	$enabled = mu_auth_is_vip_hosted()
		|| isset( $_ENV['PANTHEON_ENVIRONMENT'] )
		|| filter_var( getenv( 'MU_AUTH_ENABLE' ), FILTER_VALIDATE_BOOLEAN );

	/**
	 * Filters whether CAS authentication is active.
	 *
	 * Add this filter from a mu-plugin to force CAS on or off on a host that is
	 * not auto-detected.
	 *
	 * @param bool $enabled Whether CAS authentication is enabled.
	 */
	return (bool) apply_filters( 'mu_auth_enabled', $enabled );
}

add_action(
	'plugins_loaded',
	function () {
		if ( mu_auth_is_enabled() ) {
			add_action( 'init', 'mu_auth_disable_password_auth', 1 );
			add_action( 'init', 'mu_auth_check_login' );

			// CAS already enforces MFA, so VIP's forced two-factor would only strip
			// capabilities from CAS users. Keep VIP's policy for VIP Support bypasses,
			// and return true from this filter to keep it for everyone.
			if ( ! apply_filters( 'mu_auth_vip_two_factor_forced', false ) ) {
				add_filter(
					'wpcom_vip_is_two_factor_forced',
					function ( $forced ) {
						if ( mu_auth_is_vip_support_request() ) {
							return $forced;
						}

						return false;
					}
				);
			}
		}
	}
);

/**
 * Read an ACF repeater from the options page without ACF.
 *
 * ACF stores a repeater named $name as `options_{$name}` (the row count) and
 * each sub-field as `options_{$name}_{$row}_{$sub_field}`. Reading those
 * options directly keeps access control working when ACF is not loaded.
 *
 * @param string   $name       The repeater's field name.
 * @param string[] $sub_fields The sub-field names to read for each row.
 * @return array<int, array<string, string>>
 */
function mu_auth_get_option_rows( $name, $sub_fields ) {
	$rows  = array();
	$count = (int) get_option( "options_{$name}", 0 );

	for ( $i = 0; $i < $count; $i++ ) {
		$row = array();

		foreach ( $sub_fields as $sub_field ) {
			$row[ $sub_field ] = (string) get_option( "options_{$name}_{$i}_{$sub_field}", '' );
		}

		$rows[] = $row;
	}

	return $rows;
}

/**
 * Get who can see this site's front end: 'public', 'admins', or 'extras'.
 *
 * Uses the site's Site Visibility setting. When the network-wide restriction is
 * on, a public site is treated as 'admins'.
 *
 * @return string
 */
function mu_auth_get_site_visibility() {
	$visibility = get_option( 'options_site_visibility' );

	if ( ! in_array( $visibility, array( 'admins', 'extras' ), true ) ) {
		$visibility = 'public';
	}

	if ( 'public' === $visibility && is_multisite() && get_site_option( 'mu_auth_network_restricted' ) ) {
		$visibility = 'admins';
	}

	/**
	 * Filters who can see this site's front end.
	 *
	 * Return 'admins' or 'extras' to restrict a site from code, such as on a
	 * staging environment.
	 *
	 * @param string $visibility 'public', 'admins', or 'extras'.
	 */
	return apply_filters( 'mu_auth_site_visibility', $visibility );
}

/**
 * Check whether a MU Net ID is in this site's View Users list.
 *
 * @param string $username The MU Net ID.
 * @return bool
 */
function mu_auth_is_view_user( $username ) {
	foreach ( mu_auth_get_option_rows( 'view_users', array( 'munet' ) ) as $view_user ) {
		if ( (string) $username === trim( $view_user['munet'] ) ) {
			return true;
		}
	}

	return false;
}

/**
 * Check whether a user can see this site's front end while it is restricted.
 *
 * Super admins (administrators on a single site) and users with any role on this
 * site always can. View users can when the site allows extras.
 *
 * @param WP_User $user The user.
 * @return bool
 */
function mu_auth_user_can_view_site( $user ) {
	if ( ! $user->exists() ) {
		return false;
	}

	if ( mu_auth_is_enabled() && ! mu_auth_is_vip_support_request() ) {
		$access = mu_auth_get_user_site_access( $user->user_login, $user );
		return $access['allowed'];
	}

	if ( is_super_admin( $user->ID ) || ! empty( $user->roles ) ) {
		return true;
	}

	return 'extras' === mu_auth_get_site_visibility() && mu_auth_is_view_user( $user->user_login );
}

/**
 * Send visitors who cannot see a restricted site to log in.
 *
 * Runs on parse_request, so it covers every front-end request, including feeds
 * and sitemaps, but not wp-admin, wp-login.php, admin-ajax.php, or cron.
 * mu_auth_check_login() then sends the login to CAS, which returns the visitor
 * to this page. REST API requests are handled by mu_auth_restrict_rest_access().
 *
 * @param WP $wp The WordPress request.
 * @return void
 */
function mu_auth_restrict_site_access( $wp ) {
	if ( ! empty( $wp->query_vars['rest_route'] ) || 'public' === mu_auth_get_site_visibility() ) {
		return;
	}

	if ( mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return;
	}

	/**
	 * Filters whether a front-end request skips the site restriction.
	 *
	 * Return true for endpoints that must stay public, such as webhooks.
	 *
	 * @param bool $allowed Whether to let the request through.
	 * @param WP   $wp      The WordPress request.
	 */
	if ( apply_filters( 'mu_auth_restricted_request_allowed', false, $wp ) ) {
		return;
	}

	$current_url = mu_auth_get_current_url( false );

	// VIP caches 302s for a minute whatever the headers say; this keeps other
	// caches and browsers from storing the redirect.
	nocache_headers();
	wp_safe_redirect( wp_login_url( $current_url ) );
	exit;
}
add_action( 'parse_request', 'mu_auth_restrict_site_access', 1 );

/**
 * Reject REST API requests from users who cannot see a restricted site.
 *
 * Runs on rest_authentication_errors, after application passwords and other
 * REST authentication have set the current user.
 *
 * @param WP_Error|null|true $result The authentication result so far.
 * @return WP_Error|null|true
 */
function mu_auth_restrict_rest_access( $result ) {
	if ( is_wp_error( $result ) || 'public' === mu_auth_get_site_visibility() || mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return $result;
	}

	return new WP_Error(
		'mu_auth_site_restricted',
		__( 'This site is restricted to signed-in users.', 'mu-auth' ),
		array( 'status' => rest_authorization_required_code() )
	);
}
add_filter( 'rest_authentication_errors', 'mu_auth_restrict_rest_access', 99 );

/**
 * Reject admin-ajax.php requests from users who cannot see a restricted site.
 *
 * @return void
 */
function mu_auth_restrict_ajax_access() {
	if ( ! wp_doing_ajax() || 'public' === mu_auth_get_site_visibility() || mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return;
	}

	$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

	/**
	 * Filters whether an admin-ajax.php action skips the site restriction.
	 *
	 * @param bool   $allowed Whether to allow the AJAX action through.
	 * @param string $action  The requested AJAX action name.
	 */
	if ( apply_filters( 'mu_auth_restricted_ajax_allowed', false, $action ) ) {
		return;
	}

	wp_send_json_error(
		array( 'message' => __( 'This site is restricted to signed-in users.', 'mu-auth' ) ),
		401
	);
}
add_action( 'admin_init', 'mu_auth_restrict_ajax_access', 1 );

/**
 * Disable XML-RPC methods on restricted sites for users who cannot view the site.
 *
 * @param array<string, string> $methods Registered XML-RPC methods.
 * @return array<string, string>
 */
function mu_auth_restrict_xmlrpc_methods( $methods ) {
	if ( 'public' === mu_auth_get_site_visibility() || mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return $methods;
	}

	return array();
}
add_filter( 'xmlrpc_methods', 'mu_auth_restrict_xmlrpc_methods', 99 );

/**
 * Disable authenticated XML-RPC on restricted sites for users who cannot view the site.
 *
 * @param bool $enabled Whether XML-RPC is enabled.
 * @return bool
 */
function mu_auth_restrict_xmlrpc_enabled( $enabled ) {
	if ( ! $enabled || 'public' === mu_auth_get_site_visibility() || mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return $enabled;
	}

	return false;
}
add_filter( 'xmlrpc_enabled', 'mu_auth_restrict_xmlrpc_enabled', 99 );

/**
 * Block direct comment submissions on restricted sites from users who cannot view the site.
 *
 * @return void
 */
function mu_auth_restrict_comment_access() {
	if ( 'public' === mu_auth_get_site_visibility() || mu_auth_user_can_view_site( wp_get_current_user() ) ) {
		return;
	}

	wp_die(
		esc_html__( 'This site is restricted to signed-in users.', 'mu-auth' ),
		esc_html__( 'Access denied', 'mu-auth' ),
		array( 'response' => 403 )
	);
}
add_action( 'pre_comment_on_post', 'mu_auth_restrict_comment_access', 1 );

/**
 * Purge this site's VIP page cache when its Site Visibility changes.
 *
 * Without this, pages cached while the site was public stay visible to
 * anonymous visitors for up to 30 minutes after it is restricted.
 *
 * @return void
 */
function mu_auth_purge_page_cache() {
	if ( function_exists( 'wpvip_purge_edge_cache_for_site' ) ) {
		wpvip_purge_edge_cache_for_site();
	}
}
add_action( 'add_option_options_site_visibility', 'mu_auth_purge_page_cache' );
add_action( 'update_option_options_site_visibility', 'mu_auth_purge_page_cache' );

/**
 * Note the network-wide restriction on the Site Visibility field.
 *
 * @param array $field The ACF field.
 * @return array
 */
function mu_auth_note_network_restriction( $field ) {
	if ( is_multisite() && get_site_option( 'mu_auth_network_restricted' ) ) {
		$field['instructions'] .= ' ' . __( 'This network restricts every site, so "publicly available" acts like "Only Registered Admins".', 'mu-auth' );
	}

	return $field;
}
add_filter( 'acf/load_field/key=field_6663228344646', 'mu_auth_note_network_restriction' );

/**
 * Render the network-wide restriction setting on Network Admin > Settings.
 *
 * @return void
 */
function mu_auth_render_network_settings() {
	?>
	<h2><?php esc_html_e( 'MU Auth', 'mu-auth' ); ?></h2>
	<table class="form-table" role="presentation">
		<tr>
			<th scope="row"><?php esc_html_e( 'Restricted site access', 'mu-auth' ); ?></th>
			<td>
				<label>
					<input type="checkbox" name="mu_auth_network_restricted" value="1" <?php checked( (bool) get_site_option( 'mu_auth_network_restricted' ) ); ?> />
					<?php esc_html_e( 'Restrict every site in this network to its admins and super admins', 'mu-auth' ); ?>
				</label>
				<p class="description"><?php esc_html_e( 'Sites set to also allow View Users keep them. Pages cached while a site was public can stay visible for up to 30 minutes; purge each site\'s page cache to hide them sooner.', 'mu-auth' ); ?></p>
			</td>
		</tr>
	</table>
	<?php
}
add_action( 'wpmu_options', 'mu_auth_render_network_settings' );

/**
 * Save the network-wide restriction setting.
 *
 * Core checks the siteoptions nonce and manage_network_options before this runs.
 *
 * @return void
 */
function mu_auth_save_network_settings() {
	update_site_option( 'mu_auth_network_restricted', empty( $_POST['mu_auth_network_restricted'] ) ? 0 : 1 ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
}
add_action( 'update_wpmu_options', 'mu_auth_save_network_settings' );

/**
 * Add a role using the WordPress VIP helper when available.
 *
 * @param string $role The role name.
 * @param string $display_name The role display name.
 * @param array  $capabilities The role capabilities.
 * @return WP_Role|void
 */
function mu_auth_add_role( $role, $display_name, $capabilities ) {
	if ( function_exists( 'wpcom_vip_add_role' ) ) {
		return wpcom_vip_add_role( $role, $display_name, $capabilities );
	}

	// Keep the plugin functional outside WordPress VIP environments.
	return add_role( // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.custom_role_add_role
		$role,
		$display_name,
		$capabilities
	);
}

/**
 * Add capabilities to a role using the WordPress VIP helper when available.
 *
 * The VIP helper saves all capabilities in one write instead of one per cap.
 *
 * @param string   $role_name    The role name.
 * @param string[] $capabilities The capabilities to grant.
 * @return void
 */
function mu_auth_add_role_caps( $role_name, $capabilities ) {
	if ( function_exists( 'wpcom_vip_add_role_caps' ) ) {
		wpcom_vip_add_role_caps( $role_name, $capabilities );
		return;
	}

	$role = get_role( $role_name );

	if ( ! $role ) {
		return;
	}

	// Keep the plugin functional outside WordPress VIP environments.
	foreach ( $capabilities as $capability ) {
		$role->add_cap( $capability ); // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.custom_role_add_cap
	}
}

/**
 * Remove capabilities from a role using the WordPress VIP helper when available.
 *
 * @param string   $role_name    The role name.
 * @param string[] $capabilities The capabilities to revoke.
 * @return void
 */
function mu_auth_remove_role_caps( $role_name, $capabilities ) {
	if ( function_exists( 'wpcom_vip_remove_role_caps' ) ) {
		wpcom_vip_remove_role_caps( $role_name, $capabilities );
		return;
	}

	$role = get_role( $role_name );

	if ( ! $role ) {
		return;
	}

	// Keep the plugin functional outside WordPress VIP environments.
	foreach ( $capabilities as $capability ) {
		$role->remove_cap( $capability ); // phpcs:ignore WordPressVIPMinimum.Functions.RestrictedFunctions.custom_role_remove_cap
	}
}

/**
 * Gravity Forms Viewer Role functionality for MU Auth plugin.
 *
 * @package MU_Auth
 * @since 1.0.2
 */

/**
 * Create the Gravity Forms Viewer role.
 *
 * @return void
 */
function mu_auth_create_gravity_forms_viewer_role() {
	// Check if role already exists to avoid unnecessary processing.
	if ( get_role( 'gravity_forms_viewer' ) ) {
		return;
	}

	// Add the custom role with minimal capabilities.
	mu_auth_add_role(
		'gravity_forms_viewer',
		'Gravity Forms Viewer',
		array(
			// Basic WordPress capabilities needed for admin access.
			'read'                          => true,

			// Gravity Forms specific capabilities.
			'gravityforms_view_entries'     => true,
			'gravityforms_export_entries'   => true,
			'gravityforms_view_entry_notes' => true,
			'gravityforms_edit_entry_notes' => true,
		)
	);
}

/**
 * Check if current user has Gravity Forms Viewer role.
 *
 * @return bool True if user has the role, false otherwise.
 */
function mu_auth_is_gravity_forms_viewer() {
	$user = wp_get_current_user();

	if ( ! $user->exists() ) {
		return false;
	}

	return in_array( 'gravity_forms_viewer', $user->roles, true );
}

/**
 * Remove admin menu items except Gravity Forms for the viewer role.
 *
 * @return void
 */
function mu_auth_restrict_admin_menu_for_gravity_forms_viewer() {
	if ( ! mu_auth_is_gravity_forms_viewer() ) {
		return;
	}

	$menu_items_to_remove = array(
		'index.php',                     // Dashboard.
		'edit.php',                      // Posts.
		'upload.php',                    // Media.
		'edit.php?post_type=page',       // Pages.
		'edit-comments.php',             // Comments.
		'themes.php',                    // Appearance.
		'plugins.php',                   // Plugins.
		'users.php',                     // Users.
		'tools.php',                     // Tools.
		'options-general.php',           // Settings.
	);

	// Remove standard menu items.
	foreach ( $menu_items_to_remove as $menu_item ) {
		remove_menu_page( $menu_item );
	}

	// Remove custom post type menus.
	$custom_post_types = get_post_types(
		array(
			'public'   => true,
			'_builtin' => false,
		)
	);
	foreach ( $custom_post_types as $post_type ) {
		remove_menu_page( 'edit.php?post_type=' . $post_type );
	}
}

/**
 * Hide admin bar items for the Gravity Forms viewer role.
 *
 * @return void
 */
function mu_auth_hide_admin_bar_items_for_gravity_forms_viewer() {
	if ( ! mu_auth_is_gravity_forms_viewer() ) {
		return;
	}

	global $wp_admin_bar;

	// Remove WordPress logo and menu.
	$wp_admin_bar->remove_menu( 'wp-logo' );

	// Remove site name menu.
	$wp_admin_bar->remove_menu( 'site-name' );

	// Remove updates menu.
	$wp_admin_bar->remove_menu( 'updates' );

	// Remove comments menu.
	$wp_admin_bar->remove_menu( 'comments' );

	// Remove new content menu.
	$wp_admin_bar->remove_menu( 'new-content' );
}

/**
 * Redirect Gravity Forms viewer to entries page after login.
 *
 * @param string           $redirect_to The redirect destination URL.
 * @param string           $request     The requested redirect destination URL passed as a parameter.
 * @param WP_User|WP_Error $user        WP_User object on success, WP_Error object on failure.
 *
 * @return string The redirect URL.
 */
function mu_auth_redirect_gravity_forms_viewer_after_login( $redirect_to, $request, $user ) {
	// Ensure we have a valid user object.
	if ( ! is_a( $user, 'WP_User' ) ) {
		return $redirect_to;
	}

	if ( in_array( 'gravity_forms_viewer', $user->roles, true ) ) {
		return admin_url( 'admin.php?page=gf_entries' );
	}

	return $redirect_to;
}

/**
 * Prevent access to other admin pages for Gravity Forms viewer role.
 *
 * @return void
 */
function mu_auth_restrict_admin_access_for_gravity_forms_viewer() {
	if ( ! mu_auth_is_gravity_forms_viewer() ) {
		return;
	}

	global $pagenow;

	// Allow access to admin-ajax.php for AJAX requests.
	if ( 'admin-ajax.php' === $pagenow ) {
		return;
	}

	// Allow access to Gravity Forms pages only.
	$allowed_pages = array(
		'admin.php',
		'admin-post.php', // For form submissions/exports.
	);

	// Check if we're on an allowed page.
	if ( ! in_array( $pagenow, $allowed_pages, true ) ) {
		wp_safe_redirect( admin_url( 'admin.php?page=gf_entries' ) );
		exit;
	}

	// If on admin.php, make sure it's a Gravity Forms page.
	if ( 'admin.php' === $pagenow ) {
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$allowed_gf_pages = array(
			'gf_entries',
			'gf_entry_detail',
			'gf_export',
		);

		if ( ! in_array( $page, $allowed_gf_pages, true ) ) {
			wp_safe_redirect( admin_url( 'admin.php?page=gf_entries' ) );
			exit;
		}
	}
}

/**
 * Customize the admin footer for Gravity Forms viewer role.
 *
 * @param string $text The current admin footer text.
 *
 * @return string The modified admin footer text.
 */
function mu_auth_custom_admin_footer_for_gravity_forms_viewer( $text ) {
	if ( mu_auth_is_gravity_forms_viewer() ) {
		return '<p style="text-align: center; color: #666;">Form Data Viewer Dashboard</p>';
	}

	return $text;
}

/**
 * Initialize Gravity Forms Viewer role functionality.
 * Add this to your plugin's initialization.
 *
 * @return void
 */
function mu_auth_init_gravity_forms_viewer() {
	// Create the role.
	mu_auth_create_gravity_forms_viewer_role();

	// Add hooks.
	add_action( 'admin_menu', 'mu_auth_restrict_admin_menu_for_gravity_forms_viewer', 999 );
	add_action( 'wp_before_admin_bar_render', 'mu_auth_hide_admin_bar_items_for_gravity_forms_viewer' );
	add_filter( 'login_redirect', 'mu_auth_redirect_gravity_forms_viewer_after_login', 10, 3 );
	add_action( 'admin_init', 'mu_auth_restrict_admin_access_for_gravity_forms_viewer' );
	add_filter( 'admin_footer_text', 'mu_auth_custom_admin_footer_for_gravity_forms_viewer' );
}

// Initialize the Gravity Forms Viewer functionality.
add_action( 'init', 'mu_auth_init_gravity_forms_viewer' );

/**
 * Profiles Role functionality for MU Auth plugin.
 *
 * All users with dashboard access can manage Employee posts and Department taxonomy.
 * Users with the "Profiles Manager" role can ONLY manage employees and departments
 * (restricted from all other dashboard functionality).
 *
 * @package MU_Auth
 * @since 1.0.3
 */

/**
 * Create the Profiles Manager role.
 *
 * @return void
 */
function mu_auth_create_profiles_manager_role() {
	// Check if role already exists to avoid unnecessary processing.
	if ( get_role( 'profiles_manager' ) ) {
		return;
	}

	// Add the custom role with employee and department management capabilities.
	mu_auth_add_role(
		'profiles_manager',
		'Profiles Manager',
		array(
			// Basic WordPress capabilities needed for admin access.
			'read'                       => true,

			// Employee post type capabilities.
			'edit_employee'              => true,
			'edit_employees'             => true,
			'edit_others_employees'      => true,
			'publish_employees'          => true,
			'read_employee'              => true,
			'read_private_employees'     => true,
			'delete_employee'            => true,
			'delete_employees'           => true,
			'delete_others_employees'    => true,
			'delete_private_employees'   => true,
			'delete_published_employees' => true,
			'edit_published_employees'   => true,

			// Department taxonomy capabilities.
			'manage_department'          => true,
			'edit_department'            => true,
			'delete_department'          => true,
			'assign_department'          => true,

			// Media library access (usually needed for profile images).
			'upload_files'               => true,
		)
	);
}

/**
 * Grant employee and department capabilities to standard roles according to each
 * role's WordPress privilege level, and revoke over-privileged caps previously
 * granted to authors and contributors.
 *
 * @return void
 */
function mu_auth_grant_employee_caps_to_standard_roles() {
	$full_caps = array(
		// Employee post type capabilities.
		'edit_employee',
		'edit_employees',
		'edit_others_employees',
		'publish_employees',
		'read_employee',
		'read_private_employees',
		'delete_employee',
		'delete_employees',
		'delete_others_employees',
		'delete_private_employees',
		'delete_published_employees',
		'edit_published_employees',

		// Department taxonomy capabilities.
		'manage_department',
		'edit_department',
		'delete_department',
		'assign_department',
	);

	$role_caps_map = array(
		'administrator' => $full_caps,
		'editor'        => $full_caps,
		'author'        => array(
			'edit_employee',
			'edit_employees',
			'publish_employees',
			'read_employee',
			'delete_employee',
			'delete_employees',
			'delete_published_employees',
			'edit_published_employees',
			'assign_department',
		),
		'contributor'   => array(
			'edit_employee',
			'edit_employees',
			'read_employee',
			'delete_employee',
			'delete_employees',
			'assign_department',
		),
	);

	foreach ( $role_caps_map as $role_name => $allowed_caps ) {
		$role = get_role( $role_name );

		if ( ! $role ) {
			continue;
		}

		$missing_caps = array();
		foreach ( $allowed_caps as $cap ) {
			if ( ! $role->has_cap( $cap ) ) {
				$missing_caps[] = $cap;
			}
		}

		if ( ! empty( $missing_caps ) ) {
			mu_auth_add_role_caps( $role_name, $missing_caps );
		}

		$disallowed_caps = array_diff( $full_caps, $allowed_caps );
		$excess_caps     = array();
		foreach ( $disallowed_caps as $cap ) {
			if ( $role->has_cap( $cap ) ) {
				$excess_caps[] = $cap;
			}
		}

		if ( ! empty( $excess_caps ) ) {
			mu_auth_remove_role_caps( $role_name, $excess_caps );
		}
	}
}

/**
 * Check if current user has Profiles Manager role.
 *
 * @return bool True if user has the role, false otherwise.
 */
function mu_auth_is_profiles_manager() {
	$user = wp_get_current_user();

	if ( ! $user->exists() ) {
		return false;
	}

	return in_array( 'profiles_manager', $user->roles, true );
}

/**
 * Remove admin menu items except Employee-related items for the profiles manager role.
 *
 * @return void
 */
function mu_auth_restrict_admin_menu_for_profiles_manager() {
	if ( ! mu_auth_is_profiles_manager() ) {
		return;
	}

	$menu_items_to_remove = array(
		'index.php',                     // Dashboard.
		'edit.php',                      // Posts.
		'edit.php?post_type=page',       // Pages.
		'edit-comments.php',             // Comments.
		'themes.php',                    // Appearance.
		'plugins.php',                   // Plugins.
		'users.php',                     // Users.
		'tools.php',                     // Tools.
		'options-general.php',           // Settings.
	);

	// Remove standard menu items.
	foreach ( $menu_items_to_remove as $menu_item ) {
		remove_menu_page( $menu_item );
	}

	// Remove all custom post type menus except 'employee'.
	$custom_post_types = get_post_types(
		array(
			'public'   => true,
			'_builtin' => false,
		)
	);
	foreach ( $custom_post_types as $post_type ) {
		if ( 'employee' !== $post_type ) {
			remove_menu_page( 'edit.php?post_type=' . $post_type );
		}
	}
}

/**
 * Hide admin bar items for the Profiles Manager role.
 *
 * @return void
 */
function mu_auth_hide_admin_bar_items_for_profiles_manager() {
	if ( ! mu_auth_is_profiles_manager() ) {
		return;
	}

	global $wp_admin_bar;

	// Remove WordPress logo and menu.
	$wp_admin_bar->remove_menu( 'wp-logo' );

	// Remove site name menu (but keep view site).
	$wp_admin_bar->remove_menu( 'site-name' );

	// Remove updates menu.
	$wp_admin_bar->remove_menu( 'updates' );

	// Remove comments menu.
	$wp_admin_bar->remove_menu( 'comments' );

	// Remove new content menu (we'll add specific ones back).
	$wp_admin_bar->remove_menu( 'new-content' );
}

/**
 * Add custom "New Employee" button to admin bar for Profiles Manager.
 *
 * @return void
 */
function mu_auth_add_new_employee_admin_bar() {
	if ( ! mu_auth_is_profiles_manager() ) {
		return;
	}

	global $wp_admin_bar;

	// Add new employee link.
	$wp_admin_bar->add_menu(
		array(
			'id'     => 'new-employee',
			'title'  => '+ New Employee',
			'href'   => admin_url( 'post-new.php?post_type=employee' ),
			'parent' => 'top-secondary',
		)
	);
}

/**
 * Redirect Profiles Manager to employee list after login.
 *
 * @param string           $redirect_to The redirect destination URL.
 * @param string           $request     The requested redirect destination URL passed as a parameter.
 * @param WP_User|WP_Error $user        WP_User object on success, WP_Error object on failure.
 *
 * @return string The redirect URL.
 */
function mu_auth_redirect_profiles_manager_after_login( $redirect_to, $request, $user ) {
	// Ensure we have a valid user object.
	if ( ! is_a( $user, 'WP_User' ) ) {
		return $redirect_to;
	}

	if ( in_array( 'profiles_manager', $user->roles, true ) ) {
		return admin_url( 'edit.php?post_type=employee' );
	}

	return $redirect_to;
}

/**
 * Validate that a post or taxonomy admin request targets only employee posts or
 * department terms, checking both GET and POST parameters to prevent precedence
 * mismatches with WordPress's form handlers.
 *
 * @param string $pagenow Current admin page filename.
 * @param string $typenow Current post type global.
 * @return bool
 */
function mu_auth_is_allowed_employee_admin_request( $pagenow, $typenow ) {
	if ( in_array( $pagenow, array( 'post.php', 'post-new.php', 'edit.php' ), true ) ) {
		if ( 'post-new.php' === $pagenow || 'edit.php' === $pagenow ) {
			$post_type = isset( $_GET['post_type'] ) && is_string( $_GET['post_type'] ) ? sanitize_text_field( wp_unslash( $_GET['post_type'] ) ) : 'post'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			return 'employee' === $post_type;
		}

		$post_ids = array();
		if ( isset( $_POST['post_ID'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing
			$post_ids[] = intval( $_POST['post_ID'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		}
		if ( isset( $_GET['post'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			$post_ids[] = intval( $_GET['post'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		}

		if ( ! empty( $post_ids ) ) {
			foreach ( $post_ids as $post_id ) {
				if ( 'employee' !== get_post_type( $post_id ) ) {
					return false;
				}
			}

			return true;
		}

		return 'employee' === $typenow;
	}

	if ( in_array( $pagenow, array( 'edit-tags.php', 'term.php' ), true ) ) {
		$get_taxonomy  = isset( $_GET['taxonomy'] ) && is_string( $_GET['taxonomy'] ) ? sanitize_text_field( wp_unslash( $_GET['taxonomy'] ) ) : null; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$post_taxonomy = isset( $_POST['taxonomy'] ) && is_string( $_POST['taxonomy'] ) ? sanitize_text_field( wp_unslash( $_POST['taxonomy'] ) ) : null; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( null === $get_taxonomy && null === $post_taxonomy ) {
			return false;
		}

		return ( null === $get_taxonomy || 'department' === $get_taxonomy )
			&& ( null === $post_taxonomy || 'department' === $post_taxonomy );
	}

	return true;
}

/**
 * Prevent access to other admin pages for Profiles Manager role.
 *
 * @return void
 */
function mu_auth_restrict_admin_access_for_profiles_manager() {
	if ( ! mu_auth_is_profiles_manager() ) {
		return;
	}

	global $pagenow, $typenow;

	// Allow access to admin-ajax.php for AJAX requests.
	if ( 'admin-ajax.php' === $pagenow ) {
		return;
	}

	// Allow access to media upload for profile images.
	$allowed_pages = array(
		'post.php',
		'post-new.php',
		'edit.php',
		'edit-tags.php',
		'term.php',
		'upload.php',
		'media-upload.php',
		'async-upload.php',
	);

	// Check if we're on an allowed page.
	if ( ! in_array( $pagenow, $allowed_pages, true ) ) {
		wp_safe_redirect( admin_url( 'edit.php?post_type=employee' ) );
		exit;
	}

	if ( ! mu_auth_is_allowed_employee_admin_request( (string) $pagenow, (string) $typenow ) ) {
		wp_safe_redirect( admin_url( 'edit.php?post_type=employee' ) );
		exit;
	}
}

/**
 * Customize the admin footer for Profiles Manager role.
 *
 * @param string $text The current admin footer text.
 *
 * @return string The modified admin footer text.
 */
function mu_auth_custom_admin_footer_for_profiles_manager( $text ) {
	if ( mu_auth_is_profiles_manager() ) {
		return '<p style="text-align: center; color: #666;">Employee Profiles Dashboard</p>';
	}

	return $text;
}

/**
 * Initialize Profiles Manager role functionality.
 *
 * @return void
 */
function mu_auth_init_profiles_manager() {
	// Create the role.
	mu_auth_create_profiles_manager_role();

	// Grant capabilities to standard roles so they can also manage employees/departments.
	mu_auth_grant_employee_caps_to_standard_roles();

	// Add hooks - restrictions only apply to profiles_manager role.
	add_action( 'admin_menu', 'mu_auth_restrict_admin_menu_for_profiles_manager', 999 );
	add_action( 'wp_before_admin_bar_render', 'mu_auth_hide_admin_bar_items_for_profiles_manager' );
	add_action( 'admin_bar_menu', 'mu_auth_add_new_employee_admin_bar', 999 );
	add_filter( 'login_redirect', 'mu_auth_redirect_profiles_manager_after_login', 10, 3 );
	add_action( 'admin_init', 'mu_auth_restrict_admin_access_for_profiles_manager' );
	add_filter( 'admin_footer_text', 'mu_auth_custom_admin_footer_for_profiles_manager' );
}

// Initialize the Profiles Manager functionality.
add_action( 'init', 'mu_auth_init_profiles_manager' );

/**
 * Forms & Profiles Manager Role functionality for MU Auth plugin.
 *
 * Combined role for users who need access to both Gravity Forms entries
 * and Employee profile management.
 *
 * @package MU_Auth
 * @since 1.1.4
 */

/**
 * Create the Forms & Profiles Manager role.
 *
 * @return void
 */
function mu_auth_create_forms_profiles_manager_role() {
	if ( get_role( 'forms_profiles_manager' ) ) {
		return;
	}

	mu_auth_add_role(
		'forms_profiles_manager',
		'Forms & Profiles Manager',
		array(
			'read'                          => true,

			// Gravity Forms capabilities.
			'gravityforms_view_entries'     => true,
			'gravityforms_export_entries'   => true,
			'gravityforms_view_entry_notes' => true,
			'gravityforms_edit_entry_notes' => true,

			// Employee post type capabilities.
			'edit_employee'                 => true,
			'edit_employees'                => true,
			'edit_others_employees'         => true,
			'publish_employees'             => true,
			'read_employee'                 => true,
			'read_private_employees'        => true,
			'delete_employee'               => true,
			'delete_employees'              => true,
			'delete_others_employees'       => true,
			'delete_private_employees'      => true,
			'delete_published_employees'    => true,
			'edit_published_employees'      => true,

			// Department taxonomy capabilities.
			'manage_department'             => true,
			'edit_department'               => true,
			'delete_department'             => true,
			'assign_department'             => true,

			// Media library access for profile images.
			'upload_files'                  => true,
		)
	);
}

/**
 * Check if current user has Forms & Profiles Manager role.
 *
 * @return bool True if user has the role, false otherwise.
 */
function mu_auth_is_forms_profiles_manager() {
	$user = wp_get_current_user();

	if ( ! $user->exists() ) {
		return false;
	}

	return in_array( 'forms_profiles_manager', $user->roles, true );
}

/**
 * Remove admin menu items for the Forms & Profiles Manager role,
 * keeping Gravity Forms and Employee post type menus.
 *
 * @return void
 */
function mu_auth_restrict_admin_menu_for_forms_profiles_manager() {
	if ( ! mu_auth_is_forms_profiles_manager() ) {
		return;
	}

	$menu_items_to_remove = array(
		'index.php',               // Dashboard.
		'edit.php',                // Posts.
		'edit.php?post_type=page', // Pages.
		'edit-comments.php',       // Comments.
		'themes.php',              // Appearance.
		'plugins.php',             // Plugins.
		'users.php',               // Users.
		'tools.php',               // Tools.
		'options-general.php',     // Settings.
	);

	foreach ( $menu_items_to_remove as $menu_item ) {
		remove_menu_page( $menu_item );
	}

	// Remove custom post type menus except 'employee'.
	$custom_post_types = get_post_types(
		array(
			'public'   => true,
			'_builtin' => false,
		)
	);
	foreach ( $custom_post_types as $post_type ) {
		if ( 'employee' !== $post_type ) {
			remove_menu_page( 'edit.php?post_type=' . $post_type );
		}
	}
}

/**
 * Hide admin bar items for the Forms & Profiles Manager role.
 *
 * @return void
 */
function mu_auth_hide_admin_bar_items_for_forms_profiles_manager() {
	if ( ! mu_auth_is_forms_profiles_manager() ) {
		return;
	}

	global $wp_admin_bar;

	$wp_admin_bar->remove_menu( 'wp-logo' );
	$wp_admin_bar->remove_menu( 'site-name' );
	$wp_admin_bar->remove_menu( 'updates' );
	$wp_admin_bar->remove_menu( 'comments' );
	$wp_admin_bar->remove_menu( 'new-content' );
}

/**
 * Add custom "New Employee" button to admin bar for Forms & Profiles Manager.
 *
 * @return void
 */
function mu_auth_add_new_employee_admin_bar_for_forms_profiles_manager() {
	if ( ! mu_auth_is_forms_profiles_manager() ) {
		return;
	}

	global $wp_admin_bar;

	$wp_admin_bar->add_menu(
		array(
			'id'     => 'new-employee',
			'title'  => '+ New Employee',
			'href'   => admin_url( 'post-new.php?post_type=employee' ),
			'parent' => 'top-secondary',
		)
	);
}

/**
 * Redirect Forms & Profiles Manager to employee list after login.
 *
 * @param string           $redirect_to The redirect destination URL.
 * @param string           $request     The requested redirect destination URL passed as a parameter.
 * @param WP_User|WP_Error $user        WP_User object on success, WP_Error object on failure.
 *
 * @return string The redirect URL.
 */
function mu_auth_redirect_forms_profiles_manager_after_login( $redirect_to, $request, $user ) {
	if ( ! is_a( $user, 'WP_User' ) ) {
		return $redirect_to;
	}

	if ( in_array( 'forms_profiles_manager', $user->roles, true ) ) {
		return admin_url( 'edit.php?post_type=employee' );
	}

	return $redirect_to;
}

/**
 * Prevent access to other admin pages for the Forms & Profiles Manager role.
 *
 * @return void
 */
function mu_auth_restrict_admin_access_for_forms_profiles_manager() {
	if ( ! mu_auth_is_forms_profiles_manager() ) {
		return;
	}

	global $pagenow, $typenow;

	if ( 'admin-ajax.php' === $pagenow ) {
		return;
	}

	$allowed_pages = array(
		'admin.php',       // Gravity Forms.
		'admin-post.php',  // GF exports.
		'post.php',
		'post-new.php',
		'edit.php',
		'edit-tags.php',
		'term.php',
		'upload.php',
		'media-upload.php',
		'async-upload.php',
	);

	if ( ! in_array( $pagenow, $allowed_pages, true ) ) {
		wp_safe_redirect( admin_url( 'edit.php?post_type=employee' ) );
		exit;
	}

	// Restrict admin.php to Gravity Forms pages.
	if ( 'admin.php' === $pagenow ) {
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended

		$allowed_gf_pages = array(
			'gf_entries',
			'gf_entry_detail',
			'gf_export',
		);

		if ( ! in_array( $page, $allowed_gf_pages, true ) ) {
			wp_safe_redirect( admin_url( 'edit.php?post_type=employee' ) );
			exit;
		}
	}

	if ( ! mu_auth_is_allowed_employee_admin_request( (string) $pagenow, (string) $typenow ) ) {
		wp_safe_redirect( admin_url( 'edit.php?post_type=employee' ) );
		exit;
	}
}

/**
 * Customize the admin footer for Forms & Profiles Manager role.
 *
 * @param string $text The current admin footer text.
 *
 * @return string The modified admin footer text.
 */
function mu_auth_custom_admin_footer_for_forms_profiles_manager( $text ) {
	if ( mu_auth_is_forms_profiles_manager() ) {
		return '<p style="text-align: center; color: #666;">Forms & Profiles Dashboard</p>';
	}

	return $text;
}

/**
 * Initialize Forms & Profiles Manager role functionality.
 *
 * @return void
 */
function mu_auth_init_forms_profiles_manager() {
	mu_auth_create_forms_profiles_manager_role();

	add_action( 'admin_menu', 'mu_auth_restrict_admin_menu_for_forms_profiles_manager', 999 );
	add_action( 'wp_before_admin_bar_render', 'mu_auth_hide_admin_bar_items_for_forms_profiles_manager' );
	add_action( 'admin_bar_menu', 'mu_auth_add_new_employee_admin_bar_for_forms_profiles_manager', 999 );
	add_filter( 'login_redirect', 'mu_auth_redirect_forms_profiles_manager_after_login', 10, 3 );
	add_action( 'admin_init', 'mu_auth_restrict_admin_access_for_forms_profiles_manager' );
	add_filter( 'admin_footer_text', 'mu_auth_custom_admin_footer_for_forms_profiles_manager' );
}

// Initialize the Forms & Profiles Manager functionality.
add_action( 'init', 'mu_auth_init_forms_profiles_manager' );
