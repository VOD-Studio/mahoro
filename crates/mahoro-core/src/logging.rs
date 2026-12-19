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

/// 只在成功建立业务连接且宿主订阅 Info 时格式化，使用实际拨号链而非重新选路。
pub(crate) fn route(params: &crate::stats::NewTrackerParams) {
    with_observer(LogLevel::Info, |callback| {
        let Some(leaf) = params.chains.first() else {
            return;
        };
        let metadata = &params.metadata;
        let protocol = metadata.network.as_str().to_ascii_uppercase();
        let source = metadata.source_detail();
        let destination = metadata.remote_address();
        let mut message = format!("[{protocol}] {source} --> {destination}");
        let template = if params.rule.is_empty() {
            "[{}] {} --> {} using {}"
        } else {
            message.push_str(" match ");
            message.push_str(&params.rule);
            if !params.rule_payload.is_empty() {
                message.push('(');
                message.push_str(&params.rule_payload);
                message.push(')');
            }
            "[{}] {} --> {} match {} using {}"
        };
        message.push_str(" using ");
        if let Some(group) = params.chains.last().filter(|group| *group != leaf) {
            message.push_str(group);
            message.push('[');
            message.push_str(leaf);
            message.push(']');
        } else {
            message.push_str(leaf);
        }
        callback(LogRecord {
            level: LogLevel::Info,
            template,
            message: &message,
        });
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
