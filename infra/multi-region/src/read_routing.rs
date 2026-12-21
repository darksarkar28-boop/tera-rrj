//! Read-only routing using tenant-scoped placement and trusted replica observations.
use crate::MultiRegionService;
use std::collections::BTreeMap;
use tera_rrj_kernel::KernelError;

const MAX_OBSERVATION_AGE_MS: u64 = 5_000;
const MAX_OBSERVATIONS: usize = 64;

#[derive(Debug, Clone)]
pub struct ReadObservation {
    pub tenant_id: String,
    pub shard_id: String,
    pub placement_version: u64,
    pub region: String,
    pub observed_at_ms: u64,
    pub healthy: bool,
    pub applied_position: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ReadPolicy {
    pub allow_replica: bool,
    pub minimum_position: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReadRoute {
    pub region: String,
    pub is_replica: bool,
    pub observed_position: u64,
}

impl MultiRegionService {
    /// Select a region for reads only. The tenant, clock, and observations
    /// must come from authenticated service context, not request fields.
    /// The caller must enforce the returned read-only target; this method
    /// never authorizes writes or promotes a primary.
    pub fn route_read(
        &self,
        tenant_id: &str,
        shard_id: &str,
        policy: ReadPolicy,
        observations: &[ReadObservation],
        now_ms: u64,
    ) -> Result<Option<ReadRoute>, KernelError> {
        if observations.len() > MAX_OBSERVATIONS {
            return Err(KernelError::Validation(
                "too many regional observations".into(),
            ));
        }
        let placement = self.get(tenant_id, shard_id)?;
        if placement.deleted {
            return Ok(None);
        }
        // Pick the latest observation for each region before checking health.
        // An older healthy probe cannot hide a newly reported outage.
        let mut latest = BTreeMap::<&str, (&ReadObservation, bool)>::new();
        for observation in observations.iter().filter(|o| {
            o.tenant_id == tenant_id
                && o.shard_id == shard_id
                && o.placement_version == placement.version
                && now_ms
                    .checked_sub(o.observed_at_ms)
                    .is_some_and(|age| age <= MAX_OBSERVATION_AGE_MS)
        }) {
            latest
                .entry(&observation.region)
                .and_modify(|(previous, ambiguous)| {
                    if observation.observed_at_ms > previous.observed_at_ms {
                        *previous = observation;
                        *ambiguous = false;
                    } else if observation.observed_at_ms == previous.observed_at_ms
                        && (observation.healthy != previous.healthy
                            || observation.applied_position != previous.applied_position)
                    {
                        *ambiguous = true;
                    }
                })
                .or_insert((observation, false));
        }
        let eligible = |region: &str| {
            latest.get(region).and_then(|(o, ambiguous)| {
                (!ambiguous && o.healthy && o.applied_position >= policy.minimum_position)
                    .then_some(o.applied_position)
            })
        };
        if let Some(position) = eligible(&placement.home_region) {
            return Ok(Some(ReadRoute {
                region: placement.home_region,
                is_replica: false,
                observed_position: position,
            }));
        }
        if !policy.allow_replica
            || placement.degraded
            || self.resilience.is_tenant_degraded(tenant_id)
        {
            return Ok(None);
        }
        let best = placement
            .replica_regions
            .iter()
            .filter_map(|region| eligible(region).map(|position| (region, position)))
            .min_by(|(region_a, pos_a), (region_b, pos_b)| {
                pos_b.cmp(pos_a).then_with(|| region_a.cmp(region_b))
            });
        Ok(best.map(|(region, position)| ReadRoute {
            region: region.clone(),
            is_replica: true,
            observed_position: position,
        }))
    }
}
