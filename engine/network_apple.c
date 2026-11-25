//go:build darwin || ios

#include "network_apple.h"
#include "_cgo_export.h"
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int error_domain(nw_error_t error) {
    return error ? nw_error_get_error_domain(error) : 0;
}

static int error_code(nw_error_t error) {
    return error ? nw_error_get_error_code(error) : 0;
}

nw_connection_t lp_network_create(const char *host, const char *port, bool udp, nw_interface_type_t required) {
    nw_endpoint_t endpoint = nw_endpoint_create_host(host, port);
    if (!endpoint) return NULL;
    nw_parameters_t parameters;
    if (udp) {
        parameters = nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
    } else {
        parameters = nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, ^(nw_protocol_options_t tcp_options) {
            nw_tcp_options_set_no_delay(tcp_options, true);
        });
    }
    nw_parameters_set_required_interface_type(parameters, required);
    nw_parameters_set_service_class(parameters, nw_service_class_responsive_data);
    nw_connection_t connection = nw_connection_create(endpoint, parameters);
    nw_release(parameters);
    nw_release(endpoint);
    return connection;
}

void lp_network_start(nw_connection_t connection, uintptr_t handle) {
    dispatch_queue_t target = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
    dispatch_queue_t queue = dispatch_queue_create_with_target("LocalProxy.egress", DISPATCH_QUEUE_SERIAL, target);
    nw_connection_set_queue(connection, queue);
    dispatch_release(queue);
    __block bool ready = false;
    __block bool ended = false;
    nw_connection_set_state_changed_handler(connection, ^(nw_connection_state_t state, nw_error_t error) {
        if (ended) return;
        switch (state) {
            case nw_connection_state_ready:
                if (!ready) {
                    ready = true;
                    lpNetworkState(handle, state, 0, 0);
                }
                break;
            case nw_connection_state_preparing:
            case nw_connection_state_waiting:
                if (!ready) lpNetworkState(handle, state, error_domain(error), error_code(error));
                break;
            case nw_connection_state_failed:
            case nw_connection_state_cancelled:
                ended = true;
                lpNetworkState(handle, state, error_domain(error), error_code(error));
                break;
            default:
                break;
        }
    });
    nw_connection_start(connection);
}

static _Atomic uint32_t cellular_interface_index;
static _Atomic bool cellular_has_v4;
static _Atomic bool cellular_has_v6;
static pthread_mutex_t cellular_info_mu = PTHREAD_MUTEX_INITIALIZER;
static nw_interface_t cellular_interface_ref = NULL;
static char cellular_monitor_summary[160] = "monitor=unstarted";

uint32_t lp_network_cellular_interface_index(void) {
    return atomic_load(&cellular_interface_index);
}

void lp_network_cellular_caps(uint32_t *index, bool *has_v4, bool *has_v6) {
    if (index) *index = atomic_load(&cellular_interface_index);
    if (has_v4) *has_v4 = atomic_load(&cellular_has_v4);
    if (has_v6) *has_v6 = atomic_load(&cellular_has_v6);
}

void lp_network_cellular_monitor_info(char *buf, size_t len) {
    if (!buf || len == 0) return;
    pthread_mutex_lock(&cellular_info_mu);
    strlcpy(buf, cellular_monitor_summary, len);
    pthread_mutex_unlock(&cellular_info_mu);
}

nw_connection_t lp_network_create_bound_cellular(const char *host, const char *port, bool udp) {
    nw_interface_t iface = NULL;
    pthread_mutex_lock(&cellular_info_mu);
    if (cellular_interface_ref) {
        iface = cellular_interface_ref;
        nw_retain(iface);
    }
    pthread_mutex_unlock(&cellular_info_mu);
    if (!iface) return NULL;
    nw_endpoint_t endpoint = nw_endpoint_create_host(host, port);
    if (!endpoint) {
        nw_release(iface);
        return NULL;
    }
    nw_parameters_t parameters;
    if (udp) {
        parameters = nw_parameters_create_secure_udp(NW_PARAMETERS_DISABLE_PROTOCOL, NW_PARAMETERS_DEFAULT_CONFIGURATION);
    } else {
        parameters = nw_parameters_create_secure_tcp(NW_PARAMETERS_DISABLE_PROTOCOL, ^(nw_protocol_options_t tcp_options) {
            nw_tcp_options_set_no_delay(tcp_options, true);
        });
    }
    nw_parameters_require_interface(parameters, iface);
    nw_parameters_set_service_class(parameters, nw_service_class_responsive_data);
    nw_connection_t connection = nw_connection_create(endpoint, parameters);
    nw_release(parameters);
    nw_release(endpoint);
    nw_release(iface);
    return connection;
}

void lp_network_monitor_cellular(void) {
    // Share one interface monitor in the process. A connection-specific path can
    // disappear after a normal TCP FIN while its receive buffer still holds data.
    static nw_path_monitor_t monitor;
    monitor = nw_path_monitor_create_with_type(nw_interface_type_cellular);
    if (!monitor) return;
    dispatch_queue_t queue = dispatch_queue_create("LocalProxy.egress.cellular", DISPATCH_QUEUE_SERIAL);
    nw_path_monitor_set_queue(monitor, queue);
    dispatch_release(queue);
    __block bool available = false;
    __block uint32_t prev_index = 0;
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t path) {
        bool was_available = available;
        uint32_t old_index = prev_index;
        nw_path_status_t st = nw_path_get_status(path);
        available = st == nw_path_status_satisfied;
        __block uint32_t index = 0;
        __block nw_interface_t found = NULL;
        if (available) {
            nw_path_enumerate_interfaces(path, ^bool(nw_interface_t interface) {
                if (nw_interface_get_type(interface) != nw_interface_type_cellular) return true;
                index = nw_interface_get_index(interface);
                found = interface;
                nw_retain(found);
                return index == 0;
            });
        }
        bool v4 = available && nw_path_has_ipv4(path);
        bool v6 = available && nw_path_has_ipv6(path);
        const char *ifname = (found && nw_interface_get_name(found)) ? nw_interface_get_name(found) : "none";
        pthread_mutex_lock(&cellular_info_mu);
        if (cellular_interface_ref) nw_release(cellular_interface_ref);
        cellular_interface_ref = found;
        snprintf(cellular_monitor_summary, sizeof(cellular_monitor_summary),
                 "status=%d reason=%d if=%s(%u) v4=%d v6=%d dns=%d",
                 (int)st, (int)nw_path_get_unsatisfied_reason(path), ifname, index,
                 v4 ? 1 : 0, v6 ? 1 : 0, nw_path_has_dns(path) ? 1 : 0);
        pthread_mutex_unlock(&cellular_info_mu);
        atomic_store(&cellular_has_v4, v4);
        atomic_store(&cellular_has_v6, v6);
        atomic_store(&cellular_interface_index, index);
        prev_index = index;
        if ((was_available && !available) || (old_index != 0 && index != 0 && old_index != index)) {
            lpNetworkCellularUnavailable();
        }
        if (available && !v4 && v6 && (index != old_index || !was_available)) {
            lpNetworkCellularNAT64Refresh(index);
        }
    });
    nw_path_monitor_start(monitor);
}

static void path_address(nw_endpoint_t endpoint, char *host, uint16_t *port) {
    if (!endpoint) return;
    const char *name = nw_endpoint_get_hostname(endpoint);
    if (name) strlcpy(host, name, NI_MAXHOST);
    *port = nw_endpoint_get_port(endpoint);
    nw_release(endpoint);
}

bool lp_network_path(nw_connection_t connection, nw_interface_type_t required, struct lp_network_path *result) {
    nw_path_t path = nw_connection_copy_current_path(connection);
    if (!path) return false;
    bool matches = nw_path_uses_interface_type(path, required);
    if (matches) {
        path_address(nw_path_copy_effective_local_endpoint(path), result->local_host, &result->local_port);
        path_address(nw_path_copy_effective_remote_endpoint(path), result->remote_host, &result->remote_port);
    }
    nw_release(path);
    return matches;
}

void lp_network_diagnose(nw_connection_t connection, char *buf, size_t len) {
    if (!buf || len == 0) return;
    buf[0] = '\0';
    uint32_t cell_if = atomic_load(&cellular_interface_index);
    nw_path_t path = connection ? nw_connection_copy_current_path(connection) : NULL;
    if (!path) {
        snprintf(buf, len, "path=nil cell_if=%u", cell_if);
        return;
    }
    nw_path_status_t st = nw_path_get_status(path);
    const char *st_str = "unknown";
    switch (st) {
        case nw_path_status_invalid: st_str = "invalid"; break;
        case nw_path_status_satisfied: st_str = "satisfied"; break;
        case nw_path_status_unsatisfied: st_str = "unsatisfied"; break;
        case nw_path_status_satisfiable: st_str = "satisfiable"; break;
    }
    int reason = (int)nw_path_get_unsatisfied_reason(path);
    bool has_v4 = nw_path_has_ipv4(path);
    bool has_v6 = nw_path_has_ipv6(path);
    bool uses_cell = nw_path_uses_interface_type(path, nw_interface_type_cellular);
    nw_release(path);
    snprintf(buf, len, "path=%s reason=%d v4=%d v6=%d cell=%d cell_if=%u",
             st_str, reason, has_v4 ? 1 : 0, has_v6 ? 1 : 0, uses_cell ? 1 : 0, cell_if);
}

void lp_network_receive(nw_connection_t connection, bool udp, uint32_t maximum, uintptr_t handle) {
    nw_connection_receive_completion_t complete = ^(dispatch_data_t content, nw_content_context_t context,
                                                        bool finished, nw_error_t error) {
        const void *bytes = NULL;
        size_t size = 0;
        dispatch_data_t mapped = content ? dispatch_data_create_map(content, &bytes, &size) : NULL;
        lpNetworkReceive(handle, (void *)bytes, size, finished, error_domain(error), error_code(error));
        if (mapped) dispatch_release(mapped);
    };
    if (udp) {
        nw_connection_receive_message(connection, complete);
    } else {
        nw_connection_receive(connection, 1, maximum, complete);
    }
}

void lp_network_send(nw_connection_t connection, const void *data, size_t size, bool final, uintptr_t handle) {
    dispatch_data_t content = NULL;
    if (!final) {
        // Copy synchronously. Network.framework may retain content after cgo returns.
        content = size ? dispatch_data_create(data, size, NULL, DISPATCH_DATA_DESTRUCTOR_DEFAULT)
                       : dispatch_data_empty;
    }
    if (!final && !content) {
        lpNetworkSend(handle, nw_error_domain_posix, ENOMEM);
        return;
    }
    nw_content_context_t context = final ? NW_CONNECTION_FINAL_MESSAGE_CONTEXT
                                         : NW_CONNECTION_DEFAULT_MESSAGE_CONTEXT;
    nw_connection_send(connection, content, context, true, ^(nw_error_t error) {
        lpNetworkSend(handle, error_domain(error), error_code(error));
    });
    if (content && size) dispatch_release(content);
}

void lp_network_close(nw_connection_t connection) {
    nw_connection_cancel(connection);
    nw_release(connection);
}
