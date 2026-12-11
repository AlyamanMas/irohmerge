//! JNI entry point for the Android app: `org.irohmerge.app.Native.call(method, argsJson)`,
//! returning `{"ok": <result>}` or `{"err": "<message>"}`. A single method keeps the JNI
//! surface tiny; the methods themselves are in [`crate::jsonapi`].

use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JObject, JString};
use serde_json::{Value, json};

use crate::jsonapi::dispatch;
use crate::runtime;

#[unsafe(no_mangle)]
pub extern "system" fn Java_org_irohmerge_app_Native_call<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    method: JString<'caller>,
    args: JString<'caller>,
) -> JString<'caller> {
    runtime::init_logging();
    unowned_env
        .with_env(|env| -> jni::errors::Result<_> {
            let method = method.try_to_string(env)?;
            let args = args.try_to_string(env)?;
            let result = serde_json::from_str::<Value>(&args)
                .map_err(anyhow::Error::from)
                .and_then(|a| dispatch(&method, a));
            let out = match result {
                Ok(v) => json!({ "ok": v }),
                Err(e) => json!({ "err": format!("{e:#}") }),
            };
            env.new_string(out.to_string())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

/// `Native.init(context)`: gives iroh access to the JVM and the application context, so it
/// can read Android's DNS configuration (otherwise it falls back to public resolvers).
/// Must run before the node starts; repeated calls are ignored.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_irohmerge_app_Native_init<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    context: JObject<'caller>,
) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            if ONCE.is_completed() {
                return Ok(());
            }
            let vm = env.get_java_vm()?;
            // Leaked on purpose: both must stay valid for the life of the process.
            let ctx = env.new_global_ref(&context)?.into_raw();
            ONCE.call_once(|| unsafe {
                iroh::dns::install_android_jni_context(vm.get_raw().cast(), ctx.cast());
            });
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}
