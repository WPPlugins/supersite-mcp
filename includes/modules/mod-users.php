<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Users
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/users', array(
            'methods'  => 'GET,POST,PUT,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-users',
            'endpoint' => WPRC_Core_API::endpoint('users'),
            'label' => 'User Management',
            'description' => 'Create, read, update, and delete WordPress users',
            'methods' => array('GET', 'POST', 'PUT', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        switch ($method) {
            case 'GET':
                $response = $this->get_users($request);
                break;
            case 'POST':
                $response = $this->create_user($request);
                break;
            case 'PUT':
                $response = $this->update_user($request);
                break;
            case 'DELETE':
                $response = $this->delete_user($request);
                break;
            default:
                $response = new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }

        return $response;
    }

    private function get_users($request)
    {
        $action = $request->get_param('action') ?: 'list';

        switch ($action) {
            case 'list':
                // Bounded: per_page=-1 would otherwise return every user.
                $per_page = min(100, max(1, (int) ($request->get_param('per_page') ?: 20)));
                $paged = max(1, (int) ($request->get_param('paged') ?: 1));

                $args = array(
                    'number' => $per_page,
                    'paged' => $paged
                );

                $user_query = new WP_User_Query($args);
                $users = array();

                foreach ($user_query->get_results() as $user) {
                    $users[] = array(
                        'id' => $user->ID,
                        'username' => $user->user_login,
                        'email' => $user->user_email,
                        'display_name' => $user->display_name,
                        'roles' => $user->roles,
                        'registered' => $user->user_registered
                    );
                }

                return new WP_REST_Response(array(
                    'success' => true,
                    'users' => $users,
                    'total' => $user_query->get_total()
                ), 200);

            case 'count':
                $counts = count_users();
                return new WP_REST_Response(array(
                    'success' => true,
                    'counts' => $counts
                ), 200);
            default:
                return new WP_REST_Response(array('error' => 'Unknown action. Use list or count.'), 400);
        }
    }

    private function create_user($request)
    {
        $username = $request->get_param('username');
        $email = $request->get_param('email');
        $password = $request->get_param('password');
        $role = $request->get_param('role') ?: 'subscriber';

        if (!$username || !$email || !$password) {
            return new WP_REST_Response(array('error' => 'Username, email, and password required'), 400);
        }
        $role_check = $this->check_role($request, $role);
        if ($role_check !== true) {
            return $role_check;
        }

        $user_data = array(
            'user_login' => sanitize_user($username),
            'user_email' => sanitize_email($email),
            'user_pass' => $password,
            'role' => $role
        );

        $user_id = wp_insert_user($user_data);

        if (is_wp_error($user_id)) {
            return new WP_REST_Response(array('error' => $user_id->get_error_message()), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'User created successfully',
            'user_id' => $user_id
        ), 201);
    }

    private function update_user($request)
    {
        $user_id = (int) $request->get_param('id');
        $email = $request->get_param('email');
        $role = $request->get_param('role');

        if (!$user_id) {
            return new WP_REST_Response(array('error' => 'User ID required'), 400);
        }
        $user = get_user_by('ID', $user_id);
        if (!$user) {
            return new WP_REST_Response(array('error' => 'User not found'), 404);
        }

        if ($role !== null) {
            $role_check = $this->check_role($request, $role);
            if ($role_check !== true) {
                return $role_check;
            }
            if ($role !== 'administrator' && $this->is_last_administrator($user)) {
                return $this->last_administrator_refusal('change the role of');
            }
        }

        $update_data = array('ID' => $user_id);
        if ($email !== null)
            $update_data['user_email'] = sanitize_email($email);

        $result = wp_update_user($update_data);
        if (is_wp_error($result)) {
            return new WP_REST_Response(array('error' => $result->get_error_message()), 500);
        }

        if ($role !== null) {
            $user->set_role($role);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'User updated successfully'
        ), 200);
    }

    /**
     * Reject unknown roles, which would leave a user with no capabilities,
     * and require explicit confirmation for roles that can run the site.
     */
    private function check_role($request, $role)
    {
        $role_object = get_role((string) $role);
        if (!$role_object) {
            return new WP_REST_Response(array('error' => 'Unknown role: ' . sanitize_key((string) $role)), 400);
        }
        if (($role_object->has_cap('manage_options') || $role_object->has_cap('promote_users'))
            && $request->get_param('confirm') !== 'GRANT_ADMIN_ROLE') {
            return new WP_REST_Response(array(
                'error' => 'Assigning a role that can manage the site requires confirm=GRANT_ADMIN_ROLE'
            ), 400);
        }
        return true;
    }

    private function delete_user($request)
    {
        $user_id = (int) $request->get_param('id');
        $reassign_user_id = (int) ($request->get_param('reassign_user_id') ?: 0);

        if (!$user_id) {
            return new WP_REST_Response(array('error' => 'User ID required'), 400);
        }
        if ($request->get_param('confirm') !== 'DELETE_USER') {
            return new WP_REST_Response(array('error' => 'User deletion requires confirm=DELETE_USER'), 400);
        }
        $user = get_user_by('ID', $user_id);
        if (!$user) {
            return new WP_REST_Response(array('error' => 'User not found'), 404);
        }
        if ($this->is_last_administrator($user)) {
            return $this->last_administrator_refusal('delete');
        }

        // wp_delete_user() lives in an admin include that REST requests do
        // not load.
        if (!function_exists('wp_delete_user')) {
            require_once ABSPATH . 'wp-admin/includes/user.php';
        }
        $result = wp_delete_user($user_id, $reassign_user_id);

        if (!$result) {
            return new WP_REST_Response(array('error' => 'Failed to delete user'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'message' => 'User deleted successfully'
        ), 200);
    }

    /**
     * Whether this user is the site's only administrator. Removing that
     * account (or its role) remotely would leave nobody able to manage the
     * site from wp-admin.
     */
    private function is_last_administrator($user)
    {
        if (!in_array('administrator', (array) $user->roles, true)) {
            return false;
        }
        $admins = get_users(array('role' => 'administrator', 'fields' => 'ID', 'number' => 2));
        return count($admins) <= 1;
    }

    private function last_administrator_refusal($action)
    {
        return new WP_REST_Response(array(
            'error' => 'Cannot ' . $action . ' the only administrator: nobody would be left to manage the site. Make another user an administrator first.',
            'code' => 'wprc_last_administrator'
        ), 409);
    }
}
