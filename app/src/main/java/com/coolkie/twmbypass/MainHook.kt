package com.coolkie.twmbypass

import android.util.Log
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface
import org.luckypray.dexkit.DexKitBridge
import java.lang.reflect.Modifier

class MainHook : XposedModule() {

    companion object {
        private const val TAG = "TwmBypass"
        private const val TARGET_PACKAGE = "com.taiwanmobile.pt.customerservice"
    }

    override fun onPackageReady(param: XposedModuleInterface.PackageReadyParam) {
        if (param.packageName != TARGET_PACKAGE) return

        runCatching {
            System.loadLibrary("dexkit")
        }.onFailure {
            log(Log.ERROR, TAG, "Failed to load dexkit native library", it)
            return
        }

        val apkPath = param.applicationInfo.sourceDir ?: return

        runCatching {
            DexKitBridge.create(apkPath).use { bridge ->
                val targetClasses = bridge.findClass {
                    matcher {
                        usingStrings(
                            "/system/bin/su",
                            "com.topjohnwu.magisk",
                            "me.weishu.kernelsu",
                        )
                    }
                }

                if (targetClasses.isEmpty()) {
                    log(Log.WARN, TAG, "Root detection class not found in $TARGET_PACKAGE")
                    return
                }

                // Match method g(Context): public boolean (Context) that caches result via Boolean.booleanValue()
                var targetMethods = targetClasses.findMethod {
                    matcher {
                        modifiers = Modifier.PUBLIC
                        returnType = "boolean"
                        paramTypes("android.content.Context")
                        addInvoke {
                            declaredClass = "java.lang.Boolean"
                            name = "booleanValue"
                        }
                    }
                }

                // Fallback in case the Boolean cache is removed in a future app version
                if (targetMethods.isEmpty()) {
                    targetMethods = targetClasses.findMethod {
                        matcher {
                            modifiers = Modifier.PUBLIC
                            returnType = "boolean"
                            paramTypes("android.content.Context")
                        }
                    }
                }

                if (targetMethods.isEmpty()) {
                    log(Log.WARN, TAG, "Target root-check method not found")
                    return
                }

                for (methodData in targetMethods) {
                    val method = methodData.getMethodInstance(param.classLoader)
                    hook(method)
                        .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                        .intercept { false }
                    log(Log.INFO, TAG, "Hooked ${method.declaringClass.name}#${method.name} -> false")
                }
            }
        }.onFailure {
            log(Log.ERROR, TAG, "Error during DexKit search/hook", it)
        }
    }
}
