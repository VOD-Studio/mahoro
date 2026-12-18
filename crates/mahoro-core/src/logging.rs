//! 宿主日志入口独立于 controller 订阅和控制台。回调中的文本可能含私密信息，只能在宿主内使用。

use std::sync::Arc;

use mahoro_common::constant::LogLevel;
use mahoro_common::observer::ObserverSlot;

/// 模板总是静态文本。来自外部的自由正文使用 `{}`，不能把正文冒充模板。
#[derive(Clone, Copy, Debug)]
pub struct LogRecord<'a> {
    pub level: LogLevel,
    pub template: &'static str,
    pub message: &'a str,
}

pub type LogObserver = dyn Fn(LogRecord<'_>) + Send + Sync;

struct Subscription {
    minimum: LogLevel,
    callback: Arc<LogObserver>,
}

static LOGS: ObserverSlot<Subscription> = ObserverSlot::new();

/// 回调只做有界的非阻塞投递。传入 None 后等待正在执行的旧回调退出，不能从回调内调用。
pub fn set_log_observer(minimum: LogLevel, observer: Option<Arc<LogObserver>>) {
    LOGS.set(observer.map(|callback| Arc::new(Subscription { minimum, callback })));
}

/// controller 等已经构造正文的生产者在分发前调用一次。
pub fn emit_log(level: LogLevel, template: &'static str, message: &str) {
    with_observer(level, |callback| {
        callback(LogRecord {
            level,
            template,
            message,
        })
    });
}

pub(crate) fn with_observer(level: LogLevel, deliver: impl FnOnce(&LogObserver)) {
    if level != LogLevel::Silent {
        LOGS.notify(|sink| {
            if level as u8 >= sink.minimum as u8 {
                deliver(&*sink.callback);
            }
        });
    }
}
