# Tenant-scoped read routing

`MultiRegionService::route_read` looks up the tenant's current shard placement
and uses fresh, trusted replica observations. It prefers a healthy home
region; read fallback selects an allowed replica that has reached the caller's
minimum applied position. Old, future-dated, conflicting, cross-tenant or
wrong-placement observations cannot authorize a route. Live degraded mode
disables replica fallback.

Supply observations and time from trusted regional monitoring and derive the
tenant from verified credentials. A route is a read destination only, not
permission to promote a writer. This component does not replicate data,
configure Geo-DNS, provide fencing, deploy to a cloud region or establish
global edge latency. Those are separate acceptance requirements.
