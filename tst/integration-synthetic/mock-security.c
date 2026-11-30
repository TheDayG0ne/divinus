/* Linked only into the disposable integration binary with --wrap. Never ship it. */
#include <string.h>
#include <pthread.h>

/* glibc/FFmpeg in this container needs more stack than embedded defaults. */
int __real_pthread_attr_setstacksize(pthread_attr_t *, size_t);
int __wrap_pthread_attr_setstacksize(pthread_attr_t *attr, size_t size)
{
    return __real_pthread_attr_setstacksize(attr, size < 1048576 ? 1048576 : size);
}

/* --network none has no non-loopback address for ONVIF to advertise. */
void __wrap_network_address(char *address) { strcpy(address, "127.0.0.1"); }

int __wrap_claim_state(const char *path) { (void)path; return 1; }
int __wrap_shadow_auth_basic(const char *path, const char *authorization)
{
    (void)path;
    return authorization && !strcmp(authorization, "Basic cm9vdDp0ZXN0LW9ubHk=");
}
