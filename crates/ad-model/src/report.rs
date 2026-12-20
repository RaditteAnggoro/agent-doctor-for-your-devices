//! Scan report and finding types, field for field with `internal/core/findings`.
//! Field order matches the Go structs, which is the order Go writes them.

use serde::{Deserialize, Serialize};

use crate::list::List;
use crate::number::{go_float, go_float_option};
use crate::time::Timestamp;

fn is_zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Environment {
    pub os: String,
    pub host_os: String,
    pub architecture: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub remote: bool,
    pub os_version: String,
    pub tools: List<String>,
    pub limitations: List<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Scope {
    pub roots: List<String>,
    pub exclusions: List<String>,
    pub max_files: i64,
    pub max_depth: i64,
    pub max_bytes: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct File {
    pub path: String,
    pub size: i64,
    pub modified: Timestamp,
    pub device: String,
    pub identity: String,
    /// `None`: the link count was not measured.
    pub hardlink: Option<bool>,
    pub symlink: bool,
    pub sparse: Option<bool>,
    pub clone: Option<bool>,
    pub cloud: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub feature: String,
    pub title: String,
    pub paths: List<String>,
    pub risk: String,
    pub confidence: String,
    pub recommendation: String,
    pub why_flagged: String,
    pub evidence: List<String>,
    pub limitations: List<String>,
    pub possible_consequences: String,
    pub manual_inspection: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub junk: Option<Junk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub performance: Option<Performance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<Application>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duplicate: Option<Duplicate>,
}

/// Review preparation only. It never grants execution approval.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Decision {
    pub state: String,
    pub suggested_choice: String,
    pub action_type: String,
    pub reasons: List<String>,
    pub missing_evidence: List<String>,
    pub action_blockers: List<String>,
    pub questions: List<String>,
    pub next_steps: List<String>,
    pub potential_logical_bytes: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Junk {
    pub file: File,
    pub basename: String,
    pub kind: String,
    pub category: String,
    pub reclaimable_bytes: Option<i64>,
    pub last_accessed: Option<Timestamp>,
    pub owning_app: Option<String>,
    pub active_use_hints: List<String>,
    pub backup: bool,
    pub review_status: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Performance {
    #[serde(skip_serializing_if = "is_zero")]
    pub logical_cpus: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_free_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_compressed_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_pressure_level: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub memory_pressure_reason: String,

    pub pid: Option<i64>,
    pub process_name: Option<String>,
    pub executable_path: Option<String>,
    #[serde(serialize_with = "go_float_option")]
    pub cpu_percent: Option<f64>,
    pub cpu_semantics: String,
    pub rss_bytes: Option<i64>,
    pub memory_total_bytes: Option<i64>,
    pub memory_available_bytes: Option<i64>,
    pub swap_used_bytes: Option<i64>,
    pub disk_total_bytes: Option<i64>,
    pub disk_available_bytes: Option<i64>,
    #[serde(serialize_with = "go_float")]
    pub observation_seconds: f64,
    pub startup_source: Option<String>,
    pub owner: Option<String>,
    pub running: Option<bool>,
    pub dependency_notes: String,
    pub observed_impact: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Application {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app_role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_app: Option<bool>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub size_status: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub size_entries: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub size_limitations: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub usage_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub usage_reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub running_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_modified_at: Option<Timestamp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub related_apps: Vec<String>,

    pub name: String,
    pub version: Option<String>,
    pub location: Option<String>,
    pub source: String,
    pub install_size_bytes: Option<i64>,
    pub size_method: String,
    pub last_usage: Option<Timestamp>,
    pub usage_provenance: String,
    pub installed_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
    pub running: Option<bool>,
    pub related_services: List<String>,
    pub dependency_notes: String,
    pub uninstall_method: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Duplicate {
    pub match_type: String,
    pub hash_algorithm: String,
    pub digest: String,
    pub members: List<File>,
    pub suggested_retain: String,
    pub retain_reason: String,
    pub logical_redundant_bytes: i64,
    pub physical_reclaimable_bytes: Option<i64>,
    pub backup_warning: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Coverage {
    pub status: String,
    pub visited: i64,
    pub inaccessible: i64,
    pub skipped: i64,
    pub bytes_read: i64,
}

/// One feature's collection result (`findings.Result` in Go).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeatureResult {
    pub feature: String,
    pub support: String,
    pub coverage: Coverage,
    pub findings: List<Finding>,
    pub warnings: List<String>,
    pub errors: List<String>,
    pub observations: List<String>,
    pub collection_method: String,
}

/// Changes a scan made to the device. Scans are read-only, so these stay zero.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changes {
    pub files_removed: i64,
    pub apps_uninstalled: i64,
    pub processes_stopped: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub schema_version: String,
    pub product: String,
    pub version: String,
    pub scan_id: String,
    pub timestamp: Timestamp,
    pub display_timezone: String,
    pub environment: Environment,
    pub scope: Scope,
    pub selected_features: List<String>,
    pub method: String,
    #[serde(serialize_with = "go_float")]
    pub elapsed_seconds: f64,
    pub permissions: String,
    pub accuracy_notes: List<String>,
    pub results: List<FeatureResult>,
    pub actual_changes: Changes,
}

impl Report {
    /// The finding with this ID, in any feature (Go's `reviewer.Find`).
    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.results
            .iter()
            .flat_map(|r| r.findings.iter())
            .find(|f| f.id == id)
    }
}
