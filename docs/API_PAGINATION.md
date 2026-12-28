# API Pagination, Filtering & Sorting

- Collection endpoints (`/v1/audit`, `/v1/policies`) enforce bounded `limit` (default `50`, max `100`).
- Tenant isolation (`tenantId`) is applied **before** pagination and sorting.
- Sortable fields are restricted to an explicit allowlist (`timestamp`, `priority`) to prevent SQL injection.
