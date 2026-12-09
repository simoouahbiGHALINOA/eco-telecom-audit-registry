use sha2::{Digest, Sha256};
use std::fmt;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub sequence: u64,
    pub timestamp: u64,
    pub actor: String,
    pub event: String,
    pub previous_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuditRegistry {
    records: Vec<AuditRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyActor,
    EmptyEvent,
    TimestampRegression { previous: u64, attempted: u64 },
    SequenceMismatch { expected: u64, actual: u64 },
    PreviousHashMismatch { sequence: u64 },
    HashMismatch { sequence: u64 },
    SequenceOverflow,
}

impl fmt::Display for AuditError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyActor => write!(formatter, "audit actor must not be empty"),
            Self::EmptyEvent => write!(formatter, "audit event must not be empty"),
            Self::TimestampRegression {
                previous,
                attempted,
            } => {
                write!(
                    formatter,
                    "timestamp {attempted} precedes prior timestamp {previous}"
                )
            }
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    formatter,
                    "expected record sequence {expected}, got {actual}"
                )
            }
            Self::PreviousHashMismatch { sequence } => {
                write!(formatter, "previous hash mismatch at sequence {sequence}")
            }
            Self::HashMismatch { sequence } => {
                write!(formatter, "record hash mismatch at sequence {sequence}")
            }
            Self::SequenceOverflow => write!(formatter, "audit sequence number overflow"),
        }
    }
}

impl std::error::Error for AuditError {}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one record to the end of the registry; existing records cannot be changed through this API.
    pub fn append(
        &mut self,
        timestamp: u64,
        actor: impl Into<String>,
        event: impl Into<String>,
    ) -> Result<&AuditRecord, AuditError> {
        let actor = actor.into();
        let event = event.into();
        if actor.trim().is_empty() {
            return Err(AuditError::EmptyActor);
        }
        if event.trim().is_empty() {
            return Err(AuditError::EmptyEvent);
        }
        if let Some(previous) = self.records.last()
            && timestamp < previous.timestamp
        {
            return Err(AuditError::TimestampRegression {
                previous: previous.timestamp,
                attempted: timestamp,
            });
        }
        let sequence = u64::try_from(self.records.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self
            .records
            .last()
            .map_or_else(|| GENESIS_HASH.to_owned(), |record| record.hash.clone());
        let hash = calculate_hash(sequence, timestamp, &actor, &event, &previous_hash);
        self.records.push(AuditRecord {
            sequence,
            timestamp,
            actor,
            event,
            previous_hash,
            hash,
        });
        Ok(self.records.last().expect("record was just appended"))
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        verify_records(&self.records)
    }
}

/// Verifies an exported record slice, including sequence, link, timestamp, and content hashes.
pub fn verify_records(records: &[AuditRecord]) -> Result<(), AuditError> {
    let mut expected_previous = GENESIS_HASH;
    let mut previous_timestamp = None;
    for (index, record) in records.iter().enumerate() {
        let expected_sequence = u64::try_from(index)
            .ok()
            .and_then(|position| position.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        if record.sequence != expected_sequence {
            return Err(AuditError::SequenceMismatch {
                expected: expected_sequence,
                actual: record.sequence,
            });
        }
        if record.previous_hash != expected_previous {
            return Err(AuditError::PreviousHashMismatch {
                sequence: record.sequence,
            });
        }
        if let Some(previous) = previous_timestamp
            && record.timestamp < previous
        {
            return Err(AuditError::TimestampRegression {
                previous,
                attempted: record.timestamp,
            });
        }
        if record.actor.trim().is_empty() {
            return Err(AuditError::EmptyActor);
        }
        if record.event.trim().is_empty() {
            return Err(AuditError::EmptyEvent);
        }
        let expected_hash = calculate_hash(
            record.sequence,
            record.timestamp,
            &record.actor,
            &record.event,
            &record.previous_hash,
        );
        if record.hash != expected_hash {
            return Err(AuditError::HashMismatch {
                sequence: record.sequence,
            });
        }
        expected_previous = &record.hash;
        previous_timestamp = Some(record.timestamp);
    }
    Ok(())
}

fn calculate_hash(
    sequence: u64,
    timestamp: u64,
    actor: &str,
    event: &str,
    previous_hash: &str,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"eco-telecom-audit-registry:v1\0");
    digest.update(sequence.to_be_bytes());
    digest.update(timestamp.to_be_bytes());
    update_field(&mut digest, actor.as_bytes());
    update_field(&mut digest, event.as_bytes());
    update_field(&mut digest, previous_hash.as_bytes());
    format!("{:x}", digest.finalize())
}

fn update_field(digest: &mut Sha256, field: &[u8]) {
    digest.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(field);
}

#[cfg(test)]
mod tests {
    use super::{AuditError, AuditRegistry, GENESIS_HASH, verify_records};

    #[test]
    fn appends_and_verifies_a_linked_chain() {
        let mut registry = AuditRegistry::new();
        registry
            .append(1_000, "provisioning", "circuit-created: C-104")
            .expect("first record");
        registry
            .append(1_010, "assurance", "alarm-cleared: C-104")
            .expect("second record");
        assert_eq!(registry.records()[0].previous_hash, GENESIS_HASH);
        assert_eq!(
            registry.records()[1].previous_hash,
            registry.records()[0].hash
        );
        assert_eq!(registry.records()[0].sequence, 1);
        assert_eq!(registry.records()[1].sequence, 2);
        assert!(registry.verify().is_ok());
        assert!(verify_records(registry.records()).is_ok());
    }

    #[test]
    fn detects_content_tampering_and_link_tampering() {
        let mut registry = AuditRegistry::new();
        registry
            .append(10, "operator", "service-up")
            .expect("record");
        registry
            .append(11, "operator", "service-down")
            .expect("record");

        let mut content_tampered = registry.records().to_vec();
        content_tampered[0].event = "service-down".into();
        assert_eq!(
            verify_records(&content_tampered),
            Err(AuditError::HashMismatch { sequence: 1 })
        );

        let mut link_tampered = registry.records().to_vec();
        link_tampered[1].previous_hash = GENESIS_HASH.into();
        assert_eq!(
            verify_records(&link_tampered),
            Err(AuditError::PreviousHashMismatch { sequence: 2 })
        );
    }

    #[test]
    fn enforces_append_only_sequence_and_monotonic_time() {
        let mut registry = AuditRegistry::new();
        registry.append(20, "noc", "alarm-raised").expect("record");
        assert_eq!(
            registry.append(19, "noc", "alarm-cleared"),
            Err(AuditError::TimestampRegression {
                previous: 20,
                attempted: 19
            })
        );
        assert_eq!(registry.records().len(), 1);

        let mut wrong_sequence = registry.records().to_vec();
        wrong_sequence[0].sequence = 2;
        assert_eq!(
            verify_records(&wrong_sequence),
            Err(AuditError::SequenceMismatch {
                expected: 1,
                actual: 2
            })
        );
    }

    #[test]
    fn rejects_blank_fields_without_mutating_the_registry() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(1, "  ", "event"),
            Err(AuditError::EmptyActor)
        );
        assert_eq!(
            registry.append(1, "actor", "\t"),
            Err(AuditError::EmptyEvent)
        );
        assert!(registry.records().is_empty());
    }
}
