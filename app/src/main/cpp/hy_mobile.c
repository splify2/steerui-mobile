// The QUIC connection is thread-local. Tear it down on the worker
// exactly as on a socket loss. Existing sessions stay owned by stack.c.
#include "hy2conn.c"

void hy_network_changed(void) {
    if (!H) return;
    teardown(H,"Сеть изменилась");
    H->next_try_ms=H->bg_try_ms=0;
    H->want_up=!g_node->lazy;
}
