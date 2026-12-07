//! OpenTelemetry metrics, pushed over OTLP/HTTP.
//!
//! The exporter runs in the supervisor, in the host's namespaces, so a
//! collector on the host's loopback is reachable without opening the host
//! to the namespace that instances' traffic passes through. The supervisor
//! samples the inner daemon's `/v1/stats` over its API socket once per
//! export interval; the instruments report the latest sample.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use opentelemetry::KeyValue;
use opentelemetry::metrics::{AsyncInstrument, Meter, MeterProvider as _};
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use ownlab_api::status::InstanceStats;

use crate::paths::Config;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(60);

/// Standard variables that configure the OTLP endpoint; setting either
/// enables metrics without any `[metrics]` settings.
const ENDPOINT_VARS: [&str; 2] = [
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
];

type Snapshot = Arc<Mutex<Vec<InstanceStats>>>;

/// A running metrics pipeline.
pub struct Metrics {
    provider: SdkMeterProvider,
    snapshot: Snapshot,
    interval: Duration,
}

impl Metrics {
    /// Start exporting if an endpoint is configured (in `[metrics]` or in
    /// the standard `OTEL_EXPORTER_OTLP_*` variables).
    pub fn from_config(cfg: &Config) -> Result<Option<Self>> {
        let settings = &cfg.settings.metrics;
        let from_env = ENDPOINT_VARS
            .iter()
            .any(|v| std::env::var_os(v).is_some_and(|v| !v.is_empty()));
        if settings.otlp_endpoint.is_none() && !from_env {
            return Ok(None);
        }
        let interval = settings
            .interval
            .map_or(DEFAULT_INTERVAL, ownlab_api::resource::Duration::as_std);
        if interval < Duration::from_secs(1) {
            bail!("metrics.interval must be at least 1s");
        }
        let endpoint = settings.otlp_endpoint.as_deref().map(metrics_url);
        let metrics = Self::start(endpoint.as_deref(), interval)?;
        tracing::info!(
            endpoint = endpoint.as_deref().unwrap_or("from OTEL_EXPORTER_OTLP_*"),
            ?interval,
            "exporting OpenTelemetry metrics",
        );
        Ok(Some(metrics))
    }

    /// Build the pipeline. `endpoint` is the full URL metrics are posted
    /// to; without one, the exporter reads the standard variables.
    fn start(endpoint: Option<&str>, interval: Duration) -> Result<Self> {
        let mut exporter = MetricExporter::builder().with_http();
        if let Some(endpoint) = endpoint {
            exporter = exporter.with_endpoint(endpoint);
        }
        let exporter = exporter.build().context("setting up the OTLP exporter")?;
        let reader = PeriodicReader::builder(exporter)
            .with_interval(interval)
            .build();
        let provider = SdkMeterProvider::builder()
            .with_reader(reader)
            .with_resource(resource())
            .build();
        let snapshot = Snapshot::default();
        register(&provider.meter("ownlab"), &snapshot);
        Ok(Self {
            provider,
            snapshot,
            interval,
        })
    }

    /// Keep the sample current by polling the inner daemon's API.
    pub fn spawn_sampler(&self, socket: std::path::PathBuf) {
        let snapshot = self.snapshot.clone();
        let interval = self.interval;
        tokio::spawn(async move {
            let client = ownlab_client::Client::new(socket);
            let mut tick = tokio::time::interval(interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let stats = match client.get::<Vec<InstanceStats>>("/v1/stats").await {
                    Ok(stats) => stats,
                    Err(e) => {
                        // E.g. while the inner daemon starts. Report nothing
                        // rather than stale values.
                        tracing::debug!("sampling instance stats: {e:#}");
                        Vec::new()
                    }
                };
                *lock(&snapshot) = stats;
            }
        });
    }

    /// Export what is pending and stop. Blocks.
    pub fn shutdown(self) {
        if let Err(e) = self.provider.shutdown() {
            tracing::warn!("flushing metrics: {e}");
        }
    }
}

/// `[metrics] otlp_endpoint` is a base URL, like
/// `OTEL_EXPORTER_OTLP_ENDPOINT`: metrics go to `<base>/v1/metrics`.
fn metrics_url(base: &str) -> String {
    format!("{}/v1/metrics", base.trim_end_matches('/'))
}

fn resource() -> Resource {
    let host = rustix::system::uname()
        .nodename()
        .to_string_lossy()
        .into_owned();
    Resource::builder()
        .with_service_name("ownlab")
        .with_attributes([
            KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
            KeyValue::new("host.name", host),
        ])
        .build()
}

fn lock(snapshot: &Snapshot) -> std::sync::MutexGuard<'_, Vec<InstanceStats>> {
    snapshot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn instance_attributes(s: &InstanceStats) -> Vec<KeyValue> {
    vec![
        KeyValue::new("ownlab.project", s.project.to_string()),
        KeyValue::new("ownlab.workload", s.workload.to_string()),
        KeyValue::new("ownlab.instance", s.instance.clone()),
        KeyValue::new("ownlab.workload.kind", s.kind.to_string()),
    ]
}

fn with(mut attrs: Vec<KeyValue>, extra: KeyValue) -> Vec<KeyValue> {
    attrs.push(extra);
    attrs
}

/// Report one value per instance from the latest sample.
fn observe<T>(
    snapshot: &Snapshot,
    observer: &dyn AsyncInstrument<T>,
    value: impl Fn(&InstanceStats) -> T,
) {
    for s in lock(snapshot).iter() {
        observer.observe(value(s), &instance_attributes(s));
    }
}

/// Register the instruments. Names follow the OpenTelemetry semantic
/// conventions for containers (`container.cpu.time`, ...).
fn register(meter: &Meter, snapshot: &Snapshot) {
    let s = snapshot.clone();
    meter
        .f64_observable_counter("ownlab.instance.cpu.time")
        .with_unit("s")
        .with_description("Host CPU time used by the instance's VMM (all vCPUs)")
        .with_callback(move |o| observe(&s, o, |i| i.cpu_seconds))
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_gauge("ownlab.instance.cpu.limit")
        .with_unit("{cpu}")
        .with_description("vCPUs configured for the instance")
        .with_callback(move |o| observe(&s, o, |i| u64::from(i.cpus)))
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_gauge("ownlab.instance.memory.usage")
        .with_unit("By")
        .with_description("Resident memory of the instance's VMM: guest memory in use")
        .with_callback(move |o| observe(&s, o, |i| i.rss))
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_gauge("ownlab.instance.memory.limit")
        .with_unit("By")
        .with_description("Memory configured for the instance")
        .with_callback(move |o| observe(&s, o, |i| i.memory))
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_counter("ownlab.instance.network.io")
        .with_unit("By")
        .with_description("Bytes received and sent by the instance")
        .with_callback(move |o| {
            for i in lock(&s).iter() {
                let a = instance_attributes(i);
                let dir = |d: &'static str| KeyValue::new("network.io.direction", d);
                o.observe(i.net_rx, &with(a.clone(), dir("receive")));
                o.observe(i.net_tx, &with(a, dir("transmit")));
            }
        })
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_counter("ownlab.instance.disk.io")
        .with_unit("By")
        .with_description("Bytes read and written by the instance")
        .with_callback(move |o| {
            for i in lock(&s).iter() {
                let a = instance_attributes(i);
                let dir = |d: &'static str| KeyValue::new("disk.io.direction", d);
                o.observe(i.disk_read, &with(a.clone(), dir("read")));
                o.observe(i.disk_write, &with(a, dir("write")));
            }
        })
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_gauge("ownlab.instance.restarts")
        .with_unit("{restart}")
        .with_description("Times the instance's replica slot has been restarted")
        .with_callback(move |o| observe(&s, o, |i| u64::from(i.restarts)))
        .build();
    let s = snapshot.clone();
    meter
        .u64_observable_gauge("ownlab.instances")
        .with_unit("{instance}")
        .with_description("Live instances by workload and state")
        .with_callback(move |o| {
            let mut counts = std::collections::BTreeMap::<_, u64>::new();
            for i in lock(&s).iter() {
                let key = (
                    i.project.to_string(),
                    i.workload.to_string(),
                    i.kind.to_string(),
                    crate::events::state_name(i.state),
                );
                *counts.entry(key).or_default() += 1;
            }
            for ((project, workload, kind, state), n) in counts {
                o.observe(
                    n,
                    &[
                        KeyValue::new("ownlab.project", project),
                        KeyValue::new("ownlab.workload", workload),
                        KeyValue::new("ownlab.workload.kind", kind),
                        KeyValue::new("ownlab.instance.state", state),
                    ],
                );
            }
        })
        .build();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    use opentelemetry_proto::tonic::metrics::v1::metric::Data;
    use opentelemetry_proto::tonic::metrics::v1::number_data_point::Value as Number;
    use ownlab_api::resource::WorkloadKind;
    use ownlab_api::status::InstanceState;
    use prost::Message;

    fn sample() -> InstanceStats {
        InstanceStats {
            project: "shop".parse().unwrap(),
            workload: "api".parse().unwrap(),
            instance: "api-7f3k2".into(),
            kind: WorkloadKind::Container,
            state: InstanceState::Running,
            cpus: 2,
            memory: 512 << 20,
            cpu_seconds: 12.5,
            rss: 100 << 20,
            net_rx: 1000,
            net_tx: 2000,
            disk_read: 3000,
            disk_write: 4000,
            restarts: 1,
        }
    }

    /// Accept one OTLP/HTTP request; return its path and decoded body.
    fn receive_one(listener: &std::net::TcpListener) -> (String, ExportMetricsServiceRequest) {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        let mut len = 0;
        let mut content_type = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            let (k, v) = line.split_once(':').unwrap();
            match k.to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().unwrap(),
                "content-type" => content_type = v.trim().to_owned(),
                _ => {}
            }
        }
        assert_eq!(content_type, "application/x-protobuf");
        let mut body = vec![0; len];
        reader.read_exact(&mut body).unwrap();
        (&stream)
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .unwrap();
        let path = request_line.split(' ').nth(1).unwrap().to_owned();
        (
            path,
            ExportMetricsServiceRequest::decode(&body[..]).unwrap(),
        )
    }

    #[test]
    fn exports_instance_metrics_over_otlp_http() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || receive_one(&listener));

        let m = Metrics::start(Some(&metrics_url(&base)), Duration::from_secs(3600)).unwrap();
        *lock(&m.snapshot) = vec![sample()];
        m.provider.force_flush().unwrap();
        let (path, req) = server.join().unwrap();
        m.shutdown();

        assert_eq!(path, "/v1/metrics");
        let rm = &req.resource_metrics[0];
        let resource: Vec<_> = rm
            .resource
            .as_ref()
            .unwrap()
            .attributes
            .iter()
            .map(|kv| kv.key.as_str())
            .collect();
        assert!(resource.contains(&"service.name"), "{resource:?}");
        assert!(resource.contains(&"host.name"), "{resource:?}");

        let metrics: std::collections::HashMap<_, _> = rm.scope_metrics[0]
            .metrics
            .iter()
            .map(|m| (m.name.as_str(), m))
            .collect();
        let points = |name: &str| match metrics[name].data.as_ref().unwrap() {
            Data::Sum(s) => {
                assert!(s.is_monotonic, "{name}");
                s.data_points.clone()
            }
            Data::Gauge(g) => g.data_points.clone(),
            other => panic!("{name}: {other:?}"),
        };
        let attr = |p: &opentelemetry_proto::tonic::metrics::v1::NumberDataPoint, key: &str| {
            p.attributes
                .iter()
                .find(|kv| kv.key == key)
                .and_then(|kv| kv.value.as_ref()?.value.clone())
        };

        let cpu = points("ownlab.instance.cpu.time");
        assert_eq!(cpu[0].value, Some(Number::AsDouble(12.5)));
        assert_eq!(
            attr(&cpu[0], "ownlab.instance"),
            Some(Value::StringValue("api-7f3k2".into()))
        );
        assert_eq!(metrics["ownlab.instance.cpu.time"].unit, "s");

        let net = points("ownlab.instance.network.io");
        let rx = net
            .iter()
            .find(|p| attr(p, "network.io.direction") == Some(Value::StringValue("receive".into())))
            .unwrap();
        assert_eq!(rx.value, Some(Number::AsInt(1000)));
        assert_eq!(points("ownlab.instance.disk.io").len(), 2);
        assert_eq!(
            points("ownlab.instance.memory.usage")[0].value,
            Some(Number::AsInt(100 << 20))
        );

        let count = points("ownlab.instances");
        assert_eq!(count[0].value, Some(Number::AsInt(1)));
        assert_eq!(
            attr(&count[0], "ownlab.instance.state"),
            Some(Value::StringValue("running".into()))
        );
        for name in [
            "ownlab.instance.cpu.limit",
            "ownlab.instance.memory.limit",
            "ownlab.instance.restarts",
        ] {
            assert_eq!(points(name).len(), 1, "{name}");
        }
    }

    #[test]
    fn endpoint_is_a_base_url() {
        assert_eq!(
            metrics_url("http://localhost:4318/"),
            "http://localhost:4318/v1/metrics"
        );
        assert_eq!(
            metrics_url("https://otel.example.com/otlp"),
            "https://otel.example.com/otlp/v1/metrics"
        );
    }
}
