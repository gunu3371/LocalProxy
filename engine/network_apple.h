#pragma once

#include <Network/Network.h>
#include <netdb.h>
#include <stdint.h>

struct lp_network_path {
    char local_host[NI_MAXHOST];
    char remote_host[NI_MAXHOST];
    uint16_t local_port;
    uint16_t remote_port;
};

nw_connection_t lp_network_create(const char *host, const char *port, bool udp, nw_interface_type_t required);
void lp_network_start(nw_connection_t connection, uintptr_t handle);
void lp_network_monitor_cellular(void);
uint32_t lp_network_cellular_interface_index(void);
void lp_network_cellular_caps(uint32_t *index, bool *has_v4, bool *has_v6);
void lp_network_cellular_monitor_info(char *buf, size_t len);
nw_connection_t lp_network_create_bound_cellular(const char *host, const char *port, bool udp);
bool lp_network_path(nw_connection_t connection, nw_interface_type_t required, struct lp_network_path *result);
void lp_network_diagnose(nw_connection_t connection, char *buf, size_t len);
void lp_network_receive(nw_connection_t connection, bool udp, uint32_t maximum, uintptr_t handle);
void lp_network_send(nw_connection_t connection, const void *data, size_t size, bool final, uintptr_t handle);
void lp_network_close(nw_connection_t connection);
