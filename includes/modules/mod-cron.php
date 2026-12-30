<?php
if (!defined('ABSPATH')) { exit; }

class WPRC_Module_Cron
{
    public function register_routes($core)
    {
        register_rest_route('wp-remote-control/v1', '/cron', array(
            'methods'  => 'GET,POST,DELETE',
            'callback' => array($this, 'handle'),
            'permission_callback' => array($core, 'verify_api_key'),
        ));
    }

    public function get_capabilities()
    {
        return array(array(
            'id' => 'wp-remote-control/manage-cron',
            'endpoint' => WPRC_Core_API::endpoint('cron'),
            'label' => 'Cron Management',
            'description' => 'View, run, and delete scheduled cron jobs',
            'methods' => array('GET', 'POST', 'DELETE'),
            'auth_required' => true,
            'auth_type' => 'bearer'
        ));
    }

    public function handle($request)
    {
        $method = $request->get_method();

        switch ($method) {
            case 'GET':
                return $this->get_crons($request);
            case 'POST':
                return $this->run_cron($request);
            case 'DELETE':
                return $this->delete_cron($request);
            default:
                return new WP_REST_Response(array('error' => 'Method not allowed'), 405);
        }
    }

    private function get_crons($request)
    {
        $crons = _get_cron_array();
        $schedules = wp_get_schedules();
        $events = array();

        if (!empty($crons)) {
            foreach ($crons as $time => $cron) {
                foreach ($cron as $hook => $dings) {
                    foreach ($dings as $sig => $data) {
                        $events[] = array(
                            'hook' => $hook,
                            'timestamp' => $time,
                            'next_run' => get_date_from_gmt(gmdate('Y-m-d H:i:s', $time)),
                            'schedule' => isset($data['schedule']) ? $data['schedule'] : false,
                            'interval' => isset($data['interval']) ? $data['interval'] : false,
                            'arg_count' => count((array) ($data['args'] ?? array())),
                            'sig' => $sig
                        );
                    }
                }
            }
        }

        // Sort by next run time
        usort($events, function ($a, $b) {
            return $a['timestamp'] - $b['timestamp'];
        });

        return new WP_REST_Response(array(
            'success' => true,
            'events' => $events,
            'schedules' => $schedules
        ), 200);
    }

    private function run_cron($request)
    {
        $hook = $request->get_param('hook');
        if (!is_string($hook) || !$hook) {
            return new WP_REST_Response(array('error' => 'Hook name required'), 400);
        }

        // A job is identified by hook plus sig (or args), at any time: a
        // recurring job may have been rescheduled since it was listed.
        $args = $this->resolve_args($request, $hook);
        if (is_wp_error($args)) {
            return new WP_REST_Response(array('error' => $args->get_error_message()), $args->get_error_data());
        }

        // Only jobs that are already scheduled may be run. Otherwise this
        // route could fire any action hook in WordPress with any arguments.
        $key = md5(serialize($args));
        $crons = (array) _get_cron_array();
        $scheduled = false;
        $already_due = false;
        foreach ($crons as $time => $cron) {
            if (isset($cron[$hook][$key])) {
                $scheduled = true;
                if ((int) $time <= time()) {
                    $already_due = true;
                }
            }
        }
        if (!$scheduled) {
            return new WP_REST_Response(array(
                'error' => 'No scheduled job matches this hook and arguments. Only listed jobs can be run.'
            ), 404);
        }

        // wp_schedule_single_event() refuses a copy of a job that is overdue
        // or due within 10 minutes, which are the jobs most worth running.
        // Add a one-off copy at the front of the queue directly, as WP
        // Crontrol does. A job that is already due runs on the next cron run
        // anyway, so it is not copied and cannot run twice.
        if (!$already_due) {
            $crons[1][$hook][$key] = array('schedule' => false, 'args' => $args);
            ksort($crons);
            $saved = _set_cron_array($crons, true);
            if ($saved === false || is_wp_error($saved)) {
                return new WP_REST_Response(array('error' => 'Could not queue the job'), 500);
            }
        }

        // ALTERNATE_WP_CRON spawns by redirecting the current request, which
        // would break this API response.
        if (!(defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON)) {
            spawn_cron();
        }

        return new WP_REST_Response(array(
            'success' => true,
            'queued' => !$already_due,
            'message' => $already_due
                ? 'This job was already due. It runs on the next cron run, which has been requested.'
                : 'Job queued to run now. It runs on the next cron run, which has been requested.'
        ), 200);
    }

    private function delete_cron($request)
    {
        $hook = $request->get_param('hook');
        if (!is_string($hook) || !$hook) {
            return new WP_REST_Response(array('error' => 'Hook name required'), 400);
        }

        // Clearing every occurrence of a hook must be asked for explicitly.
        if (rest_sanitize_boolean($request->get_param('all'))) {
            $cleared = wp_unschedule_hook($hook);
            return new WP_REST_Response(array(
                'success' => true,
                'deleted' => (int) $cleared,
                'message' => (int) $cleared . ' event(s) deleted'
            ), 200);
        }

        $timestamp = (int) $request->get_param('timestamp');
        if (!$timestamp) {
            return new WP_REST_Response(array(
                'error' => 'Send timestamp (with sig or args) to delete one event, or all=true to delete every event for the hook'
            ), 400);
        }

        $args = $this->resolve_args($request, $hook, $timestamp);
        if (is_wp_error($args)) {
            return new WP_REST_Response(array('error' => $args->get_error_message()), $args->get_error_data());
        }

        if (!$this->event_exists($timestamp, $hook, $args)) {
            return new WP_REST_Response(array('error' => 'No matching scheduled event'), 404);
        }

        $result = wp_unschedule_event($timestamp, $hook, $args);
        if ($result === false || is_wp_error($result)) {
            return new WP_REST_Response(array('error' => 'Failed to delete event'), 500);
        }

        return new WP_REST_Response(array(
            'success' => true,
            'deleted' => 1,
            'message' => 'Event deleted'
        ), 200);
    }

    /**
     * Work out an event's arguments. A sig (from GET) is looked up in the
     * cron array so argument types match exactly; otherwise args may be
     * sent as an array or a JSON-encoded array.
     */
    private function resolve_args($request, $hook, $timestamp = null)
    {
        $sig = (string) $request->get_param('sig');
        if ($sig !== '') {
            foreach ((array) _get_cron_array() as $time => $cron) {
                if ($timestamp !== null && (int) $time !== $timestamp) {
                    continue;
                }
                if (isset($cron[$hook][$sig])) {
                    return isset($cron[$hook][$sig]['args']) ? $cron[$hook][$sig]['args'] : array();
                }
            }
            return new WP_Error('wprc_cron_not_found', 'No matching scheduled event', 404);
        }

        $args = $request->get_param('args');
        if ($args === null || $args === '') {
            return array();
        }
        if (is_string($args)) {
            $args = json_decode($args, true);
        }
        if (!is_array($args)) {
            return new WP_Error('wprc_cron_bad_args', 'args must be an array or a JSON-encoded array', 400);
        }
        return $args;
    }

    private function event_exists($timestamp, $hook, $args)
    {
        $crons = _get_cron_array();
        return isset($crons[$timestamp][$hook][md5(serialize($args))]);
    }
}
