//! JNI bindings for org.mahoro.android.Mahoro. All callbacks use a global
//! reference and a thread-local JNI frame, including blocking resolver jobs.

use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use jni::errors::{Result, ThrowRuntimeExAndDefault};
use jni::objects::{IntoAuto as _, JByteArray, JClass, JObject, JObjectArray, JString};
use jni::sys::jint;
use jni::{EnvUnowned, JValue, jni_sig, jni_str};

fn callback_error(_: jni::errors::Error) -> io::Error {
    io::Error::other("Android VPN callback failed")
}

#[expect(
    unsafe_code,
    reason = "JNI export with the declared static method signature"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_mahoro_android_Mahoro_start<'local>(
    mut caller: EnvUnowned<'local>,
    _class: JClass<'local>,
    home: JString<'local>,
    config: JByteArray<'local>,
    tun_fd: jint,
    host: JObject<'local>,
) -> jint {
    caller
        .with_env(|env| -> Result<_> {
            if home.is_null() || config.is_null() || host.is_null() {
                return Ok(-libc::EINVAL);
            }
            let home = home.try_to_string(env)?.into();
            let config = env.convert_byte_array(&config)?;
            let vm = env.get_java_vm()?;
            let host = Arc::new(env.new_global_ref(host)?);
            let resolver_host = Arc::clone(&host);
            let resolver_vm = vm.clone();
            let resolver = super::owner_resolver(move |protocol, source, destination| {
                resolver_vm
                    .attach_current_thread(|env| -> Result<_> {
                        let src = env.new_string(source.ip().to_string())?;
                        let dst = env.new_string(destination.ip().to_string())?;
                        let uid = env
                            .call_method(
                                &*resolver_host,
                                jni_str!("connectionOwnerUid"),
                                jni_sig!("(ILjava/lang/String;ILjava/lang/String;I)I"),
                                &[
                                    JValue::Int(protocol),
                                    JValue::Object(&src),
                                    JValue::Int(source.port().into()),
                                    JValue::Object(&dst),
                                    JValue::Int(destination.port().into()),
                                ],
                            )?
                            .i()?;
                        if uid < 0 {
                            return Ok((uid, String::new()));
                        }
                        let name = env
                            .call_method(
                                &*resolver_host,
                                jni_str!("packageName"),
                                jni_sig!("(I)Ljava/lang/String;"),
                                &[JValue::Int(uid)],
                            )?
                            .l()?;
                        let package = if name.is_null() {
                            String::new()
                        } else {
                            JString::cast_local(env, name)?.try_to_string(env)?
                        };
                        Ok((uid, package))
                    })
                    .map_err(callback_error)
            });
            Ok(super::start(
                home,
                config,
                tun_fd,
                Arc::new(move |socket| {
                    // attach_current_thread catches Java exceptions and clears
                    // them before the worker can process another socket.
                    let success = vm
                        .attach_current_thread(|env| -> Result<_> {
                            env.call_method(
                                &*host,
                                jni_str!("protect"),
                                jni_sig!("(I)Z"),
                                &[JValue::Int(socket.as_raw_fd())],
                            )?
                            .z()
                        })
                        .map_err(callback_error)?;
                    super::protect_result(success)
                }),
                Some(resolver),
            ))
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[expect(
    unsafe_code,
    reason = "JNI export with the declared static method signature"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_mahoro_android_Mahoro_stop<'local>(
    mut caller: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jint {
    caller
        .with_env(|_| -> Result<_> { Ok(super::stop()) })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[expect(
    unsafe_code,
    reason = "JNI export with the declared static method signature"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_mahoro_android_Mahoro_updateSystemDNS<'local>(
    mut caller: EnvUnowned<'local>,
    _class: JClass<'local>,
    servers: JObjectArray<'local, JString<'local>>,
) -> jint {
    caller
        .with_env(|env| -> Result<_> {
            if servers.is_null() {
                return Ok(-libc::EINVAL);
            }
            let mut addresses = Vec::new();
            for index in 0..servers.len(env)? {
                let server = servers.get_element(env, index)?;
                let server = server.auto();
                if server.is_null() {
                    return Ok(-libc::EINVAL);
                }
                let Ok(address) = server.try_to_string(env)?.parse() else {
                    return Ok(-libc::EINVAL);
                };
                addresses.push(address);
            }
            mahoro_dns::update_system_dns(addresses);
            Ok(0)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[expect(
    unsafe_code,
    reason = "JNI export with the declared static method signature"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_mahoro_android_Mahoro_flushDNS<'local>(
    mut caller: EnvUnowned<'local>,
    _class: JClass<'local>,
) -> jint {
    caller
        .with_env(|_| -> Result<_> { Ok(super::flush_dns()) })
        .resolve::<ThrowRuntimeExAndDefault>()
}
