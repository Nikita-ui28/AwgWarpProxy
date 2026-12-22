#include <jni.h>
#include <stdlib.h>
#include "_cgo_export.h"

JNIEXPORT jstring JNICALL
Java_io_github_awgproxy_NativeBridge_startNative(JNIEnv *env, jobject instance, jstring config) {
    (void)instance;
    if (config == NULL) {
        return (*env)->NewStringUTF(env, "configuration is empty");
    }
    const char *text = (*env)->GetStringUTFChars(env, config, NULL);
    if (text == NULL) {
        return (*env)->NewStringUTF(env, "could not read configuration");
    }
    char *result = GoStartProxy((char *)text);
    (*env)->ReleaseStringUTFChars(env, config, text);
    if (result == NULL) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring error = (*env)->NewStringUTF(env, result);
    free(result);
    return error;
}

JNIEXPORT void JNICALL
Java_io_github_awgproxy_NativeBridge_stopNative(JNIEnv *env, jobject instance) {
    (void)env;
    (void)instance;
    GoStopProxy();
}
