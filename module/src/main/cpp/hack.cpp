#include "hack.h"
#include "il2cpp_dump.h"
#include "log.h"
#include "xdl.h"
#include <cstring>
#include <cstdio>
#include <unistd.h>
#include <sys/system_properties.h>
#include <dlfcn.h>
#include <jni.h>
#include <thread>
#include <sys/mman.h>
#include <linux/unistd.h>
#include <array>
#include <string>

static std::string g_dump_dir;
static void *g_target_fn = nullptr;
static uint32_t g_orig_insns[4] = {0};

using open_image_t = void *(*)(char *data, uint32_t size, bool need_copy, int *error, bool force_copy, const char *name);

static void restore_hook() {
    if (!g_target_fn) return;
    uintptr_t page = (uintptr_t)g_target_fn & ~(PAGE_SIZE - 1);
    mprotect((void *)page, PAGE_SIZE * 2, PROT_READ | PROT_WRITE | PROT_EXEC);
    memcpy(g_target_fn, g_orig_insns, sizeof(g_orig_insns));
    __builtin___clear_cache((char *)g_target_fn, (char *)g_target_fn + sizeof(g_orig_insns));
}

static void install_hook();

static void *hooked_il2cpp_image_open_from_data_with_name(char *data, uint32_t size, bool need_copy, int *error, bool force_copy, const char *name) {
    if (data && size > 1024 && name) {
        std::string fname = name;
        size_t slash = fname.find_last_of("/\\");
        if (slash != std::string::npos) fname = fname.substr(slash + 1);
        if (fname.find(".dll") == std::string::npos) fname += ".dll";

        char out_path[512];
        snprintf(out_path, sizeof(out_path), "%s/dumped_%s", g_dump_dir.c_str(), fname.c_str());
        FILE *fp = fopen(out_path, "wb");
        if (fp) {
            fwrite(data, 1, size, fp);
            fclose(fp);
            LOGI("Saved decrypted DLL: %s (%u bytes)", out_path, size);
        }
    }

    restore_hook();
    void *res = ((open_image_t)g_target_fn)(data, size, need_copy, error, force_copy, name);
    install_hook();
    return res;
}

static void install_hook() {
#if defined(__aarch64__)
    if (!g_target_fn) return;
    uintptr_t page = (uintptr_t)g_target_fn & ~(PAGE_SIZE - 1);
    mprotect((void *)page, PAGE_SIZE * 2, PROT_READ | PROT_WRITE | PROT_EXEC);
    uint64_t target = (uint64_t)&hooked_il2cpp_image_open_from_data_with_name;
    uint32_t patch[4] = {
        0x58000050, // ldr x16, #8
        0xd61f0200, // br x16
        (uint32_t)(target & 0xFFFFFFFF),
        (uint32_t)(target >> 32)
    };
    memcpy(g_target_fn, patch, sizeof(patch));
    __builtin___clear_cache((char *)g_target_fn, (char *)g_target_fn + sizeof(patch));
#endif
}

void hack_start(const char *game_data_dir) {
    g_dump_dir = game_data_dir;
    bool load = false;
    for (int i = 0; i < 20; i++) {
        void *handle = xdl_open("libil2cpp.so", 0);
        if (handle) {
            load = true;
#if defined(__aarch64__)
            g_target_fn = xdl_sym(handle, "il2cpp_image_open_from_data_with_name", nullptr);
            if (g_target_fn) {
                memcpy(g_orig_insns, g_target_fn, sizeof(g_orig_insns));
                install_hook();
                LOGI("Hooked il2cpp_image_open_from_data_with_name at %p", g_target_fn);
            }
#endif
            // Ждём 15 сек, пока GameLauncher загрузит все Hotfix DLL через наш хук
            sleep(15);
            restore_hook();
            g_target_fn = nullptr;

            il2cpp_api_init(handle);
            il2cpp_dump(game_data_dir);
            break;
        } else {
            usleep(200000);
        }
    }
    if (!load) {
        LOGI("libil2cpp.so not found in thread %d", gettid());
    }
}

std::string GetLibDir(JavaVM *vms) {
    JNIEnv *env = nullptr;
    vms->AttachCurrentThread(&env, nullptr);
    jclass activity_thread_clz = env->FindClass("android/app/ActivityThread");
    if (activity_thread_clz != nullptr) {
        jmethodID currentApplicationId = env->GetStaticMethodID(activity_thread_clz,
                                                                "currentApplication",
                                                                "()Landroid/app/Application;");
        if (currentApplicationId) {
            jobject application = env->CallStaticObjectMethod(activity_thread_clz,
                                                              currentApplicationId);
            jclass application_clazz = env->GetObjectClass(application);
            if (application_clazz) {
                jmethodID get_application_info = env->GetMethodID(application_clazz,
                                                                  "getApplicationInfo",
                                                                  "()Landroid/content/pm/ApplicationInfo;");
                if (get_application_info) {
                    jobject application_info = env->CallObjectMethod(application,
                                                                     get_application_info);
                    jfieldID native_library_dir_id = env->GetFieldID(
                            env->GetObjectClass(application_info), "nativeLibraryDir",
                            "Ljava/lang/String;");
                    if (native_library_dir_id) {
                        auto native_library_dir_jstring = (jstring) env->GetObjectField(
                                application_info, native_library_dir_id);
                        auto path = env->GetStringUTFChars(native_library_dir_jstring, nullptr);
                        std::string lib_dir(path);
                        env->ReleaseStringUTFChars(native_library_dir_jstring, path);
                        return lib_dir;
                    }
                }
            }
        }
    }
    return {};
}

static std::string GetNativeBridgeLibrary() {
    auto value = std::array<char, PROP_VALUE_MAX>();
    __system_property_get("ro.dalvik.vm.native.bridge", value.data());
    return {value.data()};
}

struct NativeBridgeCallbacks {
    uint32_t version;
    void *initialize;
    void *(*loadLibrary)(const char *libpath, int flag);
    void *(*getTrampoline)(void *handle, const char *name, const char *shorty, uint32_t len);
    void *isSupported;
    void *getAppEnv;
    void *isCompatibleWith;
    void *getSignalHandler;
    void *unloadLibrary;
    void *getError;
    void *isPathSupported;
    void *initAnonymousNamespace;
    void *createNamespace;
    void *linkNamespaces;
    void *(*loadLibraryExt)(const char *libpath, int flag, void *ns);
};

bool NativeBridgeLoad(const char *game_data_dir, int api_level, void *data, size_t length) {
    sleep(5);

    auto libart = dlopen("libart.so", RTLD_NOW);
    auto JNI_GetCreatedJavaVMs = (jint (*)(JavaVM **, jsize, jsize *)) dlsym(libart, "JNI_GetCreatedJavaVMs");
    JavaVM *vms_buf[1];
    JavaVM *vms;
    jsize num_vms;
    jint status = JNI_GetCreatedJavaVMs(vms_buf, 1, &num_vms);
    if (status == JNI_OK && num_vms > 0) {
        vms = vms_buf[0];
    } else {
        return false;
    }

    auto lib_dir = GetLibDir(vms);
    if (lib_dir.empty()) return false;
    if (lib_dir.find("/lib/x86") != std::string::npos) {
        munmap(data, length);
        return false;
    }

    auto nb = dlopen("libhoudini.so", RTLD_NOW);
    if (!nb) {
        auto native_bridge = GetNativeBridgeLibrary();
        nb = dlopen(native_bridge.data(), RTLD_NOW);
    }
    if (nb) {
        auto callbacks = (NativeBridgeCallbacks *) dlsym(nb, "NativeBridgeItf");
        if (callbacks) {
            int fd = syscall(__NR_memfd_create, "anon", MFD_CLOEXEC);
            ftruncate(fd, (off_t) length);
            void *mem = mmap(nullptr, length, PROT_WRITE, MAP_SHARED, fd, 0);
            memcpy(mem, data, length);
            munmap(mem, length);
            munmap(data, length);
            char path[PATH_MAX];
            snprintf(path, PATH_MAX, "/proc/self/fd/%d", fd);

            void *arm_handle;
            if (api_level >= 26) {
                arm_handle = callbacks->loadLibraryExt(path, RTLD_NOW, (void *) 3);
            } else {
                arm_handle = callbacks->loadLibrary(path, RTLD_NOW);
            }
            if (arm_handle) {
                auto init = (void (*)(JavaVM *, void *)) callbacks->getTrampoline(arm_handle, "JNI_OnLoad", nullptr, 0);
                init(vms, (void *) game_data_dir);
                return true;
            }
            close(fd);
        }
    }
    return false;
}

void hack_prepare(const char *game_data_dir, void *data, size_t length) {
    int api_level = android_get_device_api_level();
#if defined(__i386__) || defined(__x86_64__)
    if (!NativeBridgeLoad(game_data_dir, api_level, data, length)) {
#endif
        hack_start(game_data_dir);
#if defined(__i386__) || defined(__x86_64__)
    }
#endif
}

#if defined(__arm__) || defined(__aarch64__)
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    auto game_data_dir = (const char *) reserved;
    std::thread hack_thread(hack_start, game_data_dir);
    hack_thread.detach();
    return JNI_VERSION_1_6;
}
#endif
