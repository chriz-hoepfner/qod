#pragma once

#include "duckdb.hpp"
#include "duckdb/common/column_index.hpp"
#include "duckdb/planner/operator/logical_secure_view.hpp"

#include <functional>
#include <string>
#include <vector>

namespace qod {

//! Identity substitution is performed by the manager, before this is signed into a handle.
struct RowPolicy {
	std::string id;
	std::string catalog;
	std::string schema;
	std::string table;
	std::string sql;

	bool operator==(const RowPolicy &other) const;
};

bool RowPolicyMatches(const RowPolicy &policy, const std::string &catalog, const std::string &schema,
                      const std::string &table);

//! True when a policy's catalog, schema or table `name` is empty or ASCII whitespace only: no object
//! is named so the manager would scope a policy to, and a signed one refuses the handle or snapshot.
bool BlankPolicyScope(const std::string &name);

//! True when a row predicate or a column mask would not bind and run under the default settings: a
//! default collation is in effect, or the session set any setting of its own (DuckDB's or an
//! extension's, TimeZone and Calendar included) other than `schema` and `search_path`. Both policy
//! binders refuse then, and a prepared statement is bound again: a short denylist drifts.
bool PolicySettingsOverridden(duckdb::ClientContext &context);

//! A node-created optimization boundary, not a catalog view and never a definer-rights boundary.
//! SQL cannot construct one. DuckDB's secure-view optimizer protects caller expressions from being
//! evaluated on rows removed by its child filter, including when filter pushdown is enabled.
class RowPolicyBoundary : public duckdb::LogicalSecureView {
public:
	RowPolicyBoundary(duckdb::unique_ptr<duckdb::LogicalOperator> child,
	                  std::vector<RowPolicy> policies);
	std::vector<RowPolicy> policies;
	std::vector<duckdb::unique_ptr<duckdb::Expression>> predicates;
	const duckdb::LogicalOperator *scan;
	duckdb::vector<duckdb::ColumnIndex> column_ids;
	duckdb::vector<duckdb::ProjectionIndex> projection_ids;
	duckdb::TableIndex table_index;
	duckdb::vector<duckdb::Identifier> names;
	duckdb::vector<duckdb::LogicalType> types;
};

//! Applies every matching predicate (permissive OR) to every bound base-table scan. Unsupported
//! protected writes and binding failures refuse; policies never fall back to an unfiltered scan.
using RowPolicyObserver = std::function<void(const RowPolicy &, const std::string &)>;
void ApplyRowPolicies(duckdb::ClientContext &context, duckdb::unique_ptr<duckdb::LogicalOperator> &plan,
					  const std::vector<RowPolicy> &policies, RowPolicyObserver failure = nullptr);

//! Rechecks placement after other post-bind extensions, before optimization. Rejects an unguarded
//! protected scan, a changed filter or a boundary from another policy set.
void VerifyRowPolicies(duckdb::LogicalOperator &plan, const std::vector<RowPolicy> &policies);

} // namespace qod
