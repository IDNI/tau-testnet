#include <jni.h>
#include <vector>
#include <string.h>

#include <blst.h>

static void throwIllegalArg(JNIEnv* env, const char* msg) {
    jclass ex = env->FindClass("java/lang/IllegalArgumentException");
    if (ex) env->ThrowNew(ex, msg);
}

// Must equal the node's G2Basic verifier DST, or no signature verifies.
static const char* BLS_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

extern "C" JNIEXPORT jbyteArray JNICALL
Java_org_tau_wallet_crypto_Bls_nativeSkToPk(JNIEnv* env, jclass, jbyteArray skArr) {
    if (skArr == nullptr) {
        throwIllegalArg(env, "secret key is null");
        return nullptr;
    }

    jsize sk_len = env->GetArrayLength(skArr);
    if (sk_len != 32) {
        throwIllegalArg(env, "secret key must be 32 bytes");
        return nullptr;
    }

    jbyte* sk_bytes = env->GetByteArrayElements(skArr, nullptr);

    blst_scalar sk;
    blst_scalar_from_be_bytes(&sk, reinterpret_cast<unsigned char*>(sk_bytes), 32);
    if (!blst_sk_check(&sk)) {
        env->ReleaseByteArrayElements(skArr, sk_bytes, JNI_ABORT);
        throwIllegalArg(env, "invalid secret key");
        return nullptr;
    }

    blst_p1 pk;
    blst_sk_to_pk_in_g1(&pk, &sk);

    unsigned char out48[48];
    blst_p1_compress(out48, &pk);

    env->ReleaseByteArrayElements(skArr, sk_bytes, JNI_ABORT);

    jbyteArray ret = env->NewByteArray(48);
    if (!ret) return nullptr;
    env->SetByteArrayRegion(ret, 0, 48, reinterpret_cast<const jbyte*>(out48));
    return ret;
}

extern "C" JNIEXPORT jbyteArray JNICALL
Java_org_tau_wallet_crypto_Bls_nativeSign(JNIEnv* env, jclass, jbyteArray skArr, jbyteArray msgArr) {
    if (skArr == nullptr || msgArr == nullptr) {
        throwIllegalArg(env, "secret key or message is null");
        return nullptr;
    }

    jsize sk_len = env->GetArrayLength(skArr);
    if (sk_len != 32) {
        throwIllegalArg(env, "secret key must be 32 bytes");
        return nullptr;
    }

    jsize msg_len = env->GetArrayLength(msgArr);
    if (msg_len <= 0) {
        throwIllegalArg(env, "message must be non-empty");
        return nullptr;
    }

    jbyte* sk_bytes = env->GetByteArrayElements(skArr, nullptr);
    jbyte* msg_bytes = env->GetByteArrayElements(msgArr, nullptr);

    blst_scalar sk;
    blst_scalar_from_be_bytes(&sk, reinterpret_cast<unsigned char*>(sk_bytes), 32);
    if (!blst_sk_check(&sk)) {
        env->ReleaseByteArrayElements(skArr, sk_bytes, JNI_ABORT);
        env->ReleaseByteArrayElements(msgArr, msg_bytes, JNI_ABORT);
        throwIllegalArg(env, "invalid secret key");
        return nullptr;
    }

    blst_p2 hash;
    blst_hash_to_g2(&hash,
                    reinterpret_cast<unsigned char*>(msg_bytes), static_cast<size_t>(msg_len),
                    reinterpret_cast<const unsigned char*>(BLS_DST), strlen(BLS_DST),
                    nullptr, 0);

    blst_p2 sig;
    blst_sign_pk_in_g1(&sig, &hash, &sk);

    unsigned char out96[96];
    blst_p2_compress(out96, &sig);

    env->ReleaseByteArrayElements(skArr, sk_bytes, JNI_ABORT);
    env->ReleaseByteArrayElements(msgArr, msg_bytes, JNI_ABORT);

    jbyteArray ret = env->NewByteArray(96);
    if (!ret) return nullptr;
    env->SetByteArrayRegion(ret, 0, 96, reinterpret_cast<const jbyte*>(out96));
    return ret;
}
