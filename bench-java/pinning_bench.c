/*
 * JNI helper for PinningBench: call LockSupport.park() with a native frame on
 * the stack.  The virtual thread is pinned by that native frame, so JFR emits
 * jdk.VirtualThreadPinned when it blocks.
 */
#include <jni.h>

JNIEXPORT void JNICALL
Java_PinningBench_park(JNIEnv *env, jclass clazz)
{
    (void)clazz;
    jclass lock_support =
        (*env)->FindClass(env, "java/util/concurrent/locks/LockSupport");
    if (lock_support == NULL) {
        return;
    }
    jmethodID park = (*env)->GetStaticMethodID(env, lock_support, "park", "()V");
    if (park == NULL) {
        return;
    }
    (*env)->CallStaticVoidMethod(env, lock_support, park);
}
