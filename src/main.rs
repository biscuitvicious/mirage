use std::{env, fs::File, io, sync::Arc, time::Instant};

use anyhow::Context;
use tracing::info;
use tracing_subscriber::fmt::{format::Writer, FormatFields, FormattedFields};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::{
    filter::LevelFilter, layer::SubscriberExt, registry::Registry, util::SubscriberInitExt,
    EnvFilter,
};

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
use mimalloc::MiMalloc;

#[cfg(all(not(target_os = "android"), target_arch = "x86_64"))]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> anyhow::Result<()> {
    let total_start = Instant::now();

    init_tracing_subscriber()?;

    let result = mirage::app::run(env::args);

    let total_time = total_start.elapsed();
    if total_time.as_secs_f64() > 0.01 {
        info!(
            "Exiting app, total execution time: {:.2}s",
            total_time.as_secs_f64()
        );
    }

    result
}

fn init_tracing_subscriber() -> anyhow::Result<()> {
    let env_filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::OFF.into())
        .from_env_lossy();

    let writer = if let Ok(log_path) = env::var("MIRAGE_LOG_FILE") {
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
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(file)
    } else {
        tracing_subscriber::fmt::writer::BoxMakeWriter::new(Arc::new(io::stderr()))
    };

    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(writer)
        .with_ansi(false)
        .without_time()
        .with_target(false)
        .event_format(LogFormat);

    Registry::default().with(env_filter).with(fmt_layer).init();

    Ok(())
}

struct LogFormat;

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

        if let Some(span) = ctx.current_span().id().and_then(|id| ctx.span(id)) {
            write!(writer, "{}", span.name())?;
            if let Some(fields) = span.extensions().get::<FormattedFields<N>>() {
                if !fields.is_empty() {
                    let pretty: String = fields
                        .as_str()
                        .split(' ')
                        .map(|pair| {
                            if let Some((k, v)) = pair.split_once('=') {
                                format!("{}:{}", k, v)
                            } else {
                                pair.to_string()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    write!(writer, "[{}]", pretty)?;
                }
            }
            write!(writer, ": ")?;
        }

        ctx.format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}
