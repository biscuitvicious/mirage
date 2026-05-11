use std::{env, fs::File, io, sync::Arc};

use anyhow::Context;
use tracing_subscriber::{
    EnvFilter,
    filter::LevelFilter,
    fmt::{FormatFields, FormattedFields, format::Writer, writer::BoxMakeWriter},
    layer::SubscriberExt,
    registry::{LookupSpan, Registry},
    util::SubscriberInitExt,
};

pub fn init_tracing_subscriber() -> anyhow::Result<()> {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::OFF.into())
        .from_env_lossy();

    let writer = if let Ok(log_path) = env::var("MIRAGE_LOG_FILE") {
        if let Some(tcp_addr) = log_path.strip_prefix("tcp:") {
            use std::net::TcpStream;
            let stream = TcpStream::connect(tcp_addr).with_context(|| {
                format!("Failed to connect to logging TCP address: '{}'", tcp_addr)
            })?;
            BoxMakeWriter::new(Arc::new(stream))
        } else if let Some(socket_path) = log_path.strip_prefix("unix:") {
            use std::os::unix::net::UnixStream;
            let stream = UnixStream::connect(socket_path).with_context(|| {
                format!("Failed to connect to logging socket at: '{}'", socket_path)
            })?;
            BoxMakeWriter::new(Arc::new(stream))
        } else {
            let file = File::options()
                .create(true)
                .append(true)
                .open(&log_path)
                .with_context(|| {
                    format!(
                        "Failed to open configured MIRAGE_LOG_FILE for writing: '{}'",
                        log_path
                    )
                })?;
            BoxMakeWriter::new(file)
        }
    } else {
        BoxMakeWriter::new(Arc::new(io::stderr()))
    };

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .fmt_fields(LogFieldFormatter)
        .event_format(LogFormat {
            max_head_spans: 2,
            max_tail_spans: 2,
        });

    Registry::default().with(env_filter).with(fmt_layer).init();

    Ok(())
}

struct LogFormat {
    max_head_spans: usize,
    max_tail_spans: usize,
}

impl<S, N> tracing_subscriber::fmt::FormatEvent<S, N> for LogFormat
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &tracing_subscriber::fmt::FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let meta = event.metadata();

        if let Some(file) = meta.file() {
            let parts: Vec<&str> = file.rsplit('/').take(2).collect();
            let display = parts.iter().rev().copied().collect::<Vec<_>>().join("/");
            write!(writer, "{}", display)?;
            if let Some(line) = meta.line() {
                write!(writer, ":{}", line)?;
            }
            write!(writer, ": ")?;
        }

        write!(writer, "{} ", meta.level())?;

        if let Some(scope) = ctx.event_scope() {
            let spans: Vec<_> = scope.from_root().collect();
            let has_spans = !spans.is_empty();

            if spans.len() <= self.max_head_spans + self.max_tail_spans {
                for span in spans {
                    write!(writer, "{}", span.name())?;
                    if let Some(fields) = span.extensions().get::<FormattedFields<N>>()
                        && !fields.is_empty()
                    {
                        write!(writer, "[{}]", fields.as_str())?;
                    }
                    write!(writer, ":")?;
                }
            } else {
                for span in &spans[0..self.max_head_spans] {
                    write!(writer, "{}", span.name())?;
                    if let Some(fields) = span.extensions().get::<FormattedFields<N>>()
                        && !fields.is_empty()
                    {
                        write!(writer, "[{}]", fields.as_str())?;
                    }
                    write!(writer, ":")?;
                }

                if self.max_head_spans > 0 || self.max_tail_spans > 0 {
                    write!(writer, "...:")?;
                }

                for span in &spans[spans.len() - self.max_tail_spans..] {
                    write!(writer, "{}", span.name())?;
                    if let Some(fields) = span.extensions().get::<FormattedFields<N>>()
                        && !fields.is_empty()
                    {
                        write!(writer, "[{}]", fields.as_str())?;
                    }
                    write!(writer, ":")?;
                }
            }
            if has_spans {
                write!(writer, " ")?;
            }
        }

        ctx.format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}
struct LogFieldFormatter;

impl<'writer> tracing_subscriber::fmt::FormatFields<'writer> for LogFieldFormatter {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        writer: Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        let mut visitor = LogFieldVisitor {
            writer,
            first: true,
        };
        fields.record(&mut visitor);
        Ok(())
    }
}

struct LogFieldVisitor<'writer> {
    writer: Writer<'writer>,
    first: bool,
}

impl<'writer> tracing::field::Visit for LogFieldVisitor<'writer> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if !self.first {
            let _ = write!(self.writer, ", ");
        }
        self.first = false;

        let value_str = format!("{:?}", value);
        if field.name() == "message" {
            let _ = write!(self.writer, "{}", value_str);
        } else {
            let _ = write!(self.writer, "{}:{}", field.name(), value_str);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tracing::{info, info_span};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    struct SharedWriterGuard<'a>(std::sync::MutexGuard<'a, Vec<u8>>);

    impl<'a> std::io::Write for SharedWriterGuard<'a> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    impl<'a> MakeWriter<'a> for SharedWriter {
        type Writer = SharedWriterGuard<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            SharedWriterGuard(self.0.lock().unwrap())
        }
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct DummyMetrics {
        stat: String,
        mmap: String,
    }

    #[test]
    fn test_log_format_no_spaces_in_structs() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let metrics = DummyMetrics {
                stat: "1.2ms".to_string(),
                mmap: "40us".to_string(),
            };

            let span = info_span!("test_span", metrics = ?metrics, id = 42);
            let _guard = span.enter();

            info!(test_val = 123, "this is a test");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains(
                "test_span[metrics:DummyMetrics { stat: \"1.2ms\", mmap: \"40us\" }, id:42]: "
            ),
            "Span formatting is incorrect. Output was: {}",
            output
        );

        assert!(
            output.contains("test_val:123"),
            "Event formatting is incorrect. Output was: {}",
            output
        );

        assert!(
            output.contains("this is a test"),
            "Message is missing. Output was: {}",
            output
        );

        assert!(
            !output.contains("message:"),
            "Output still contains 'message:' prefix: {}",
            output
        );
    }

    #[test]
    fn test_log_format_nested_spans() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let outer_span = info_span!("outer_span", outer_id = 1);
            let _outer_guard = outer_span.enter();

            let inner_span = info_span!("inner_span", inner_id = 2);
            let _inner_guard = inner_span.enter();

            info!(test_val = 456, "nested message");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains(
                "outer_span[outer_id:1]:inner_span[inner_id:2]: nested message, test_val:456"
            ),
            "Nested span formatting is incorrect. Output was: {}",
            output
        );
    }

    #[test]
    fn test_log_format_empty_span_fields() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span = info_span!("empty_span");
            let _guard = span.enter();

            info!("message with empty span");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains("empty_span: message with empty span"),
            "Empty span formatting is incorrect (should not contain []). Output was: {}",
            output
        );
    }

    #[test]
    fn test_log_format_file_line_level() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            info!("just checking file and line");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.starts_with("src/logging.rs:"),
            "Missing file name formatting. Output was: {}",
            output
        );
        assert!(
            output.contains(": INFO just checking file and line"),
            "Missing log level or message formatting. Output was: {}",
            output
        );
    }

    #[test]
    fn test_log_format_truncated_spans() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span1 = info_span!("span1");
            let _g1 = span1.enter();
            let span2 = info_span!("span2");
            let _g2 = span2.enter();
            let span3 = info_span!("span3");
            let _g3 = span3.enter();
            let span4 = info_span!("span4");
            let _g4 = span4.enter();
            let span5 = info_span!("span5");
            let _g5 = span5.enter();

            info!("deeply nested message");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains("span1:span2:...:span4:span5: deeply nested message"),
            "Truncated span formatting is incorrect. Output was: {}",
            output
        );
    }

    #[test]
    fn test_log_format_truncated_spans_zero_head() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 0,
                max_tail_spans: 2,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span1 = info_span!("span1");
            let _g1 = span1.enter();
            let span2 = info_span!("span2");
            let _g2 = span2.enter();
            let span3 = info_span!("span3");
            let _g3 = span3.enter();

            info!("message");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains("...:span2:span3: message"),
            "Zero head span formatting is incorrect. Output was: {}",
            output
        );
    }

    #[test]
    fn test_log_format_truncated_spans_zero_tail() {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = SharedWriter(buf.clone());

        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .fmt_fields(LogFieldFormatter)
            .event_format(LogFormat {
                max_head_spans: 2,
                max_tail_spans: 0,
            });

        let subscriber = Registry::default().with(fmt_layer);

        tracing::subscriber::with_default(subscriber, || {
            let span1 = info_span!("span1");
            let _g1 = span1.enter();
            let span2 = info_span!("span2");
            let _g2 = span2.enter();
            let span3 = info_span!("span3");
            let _g3 = span3.enter();

            info!("message");
        });

        let output_bytes = buf.lock().unwrap().clone();
        let output = String::from_utf8_lossy(&output_bytes);

        assert!(
            output.contains("span1:span2:...: message"),
            "Zero tail span formatting is incorrect. Output was: {}",
            output
        );
    }
}
