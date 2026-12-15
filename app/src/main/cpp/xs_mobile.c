// The public stats callback reports zero MTU both on retry and on final
// shutdown (including signed revocation). Only the former permits fallback.
// Keep this query beside the unmodified implementation of the opaque handle.
#include "xsclient.c"

int mobile_xs_retrying(struct xs_fd_control *ctl) {
    if (!ctl) return 0;
    pthread_mutex_lock(&ctl->lock);
    int retrying=ctl->run && !ctl->run->stop && !ctl->run->blocked;
    pthread_mutex_unlock(&ctl->lock);
    return retrying;
}
