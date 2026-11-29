package ai.starlake.query.ondemand.rbac

import ai.starlake.query.edge.rls.RowPolicyDefinition
import ai.starlake.query.ondemand.state.{
  ControlPlaneStore,
  RbacRole,
  RoleColumnPolicy,
  RoleRowPolicy
}

/** The boot report of stored row and column policies whose catalog, schema or table is blank after
  * trim. Such a policy matches no table, so it never applied: a manifest import stored them
  * verbatim before it shared the create's validation (`RowPolicyDefinition`,
  * `ColumnPolicyDefinition`). The manager now refuses to send one to a node, which refuses every
  * statement of a principal holding it, so an operator deletes and recreates each. One line per
  * policy, on stderr (the logger's default level is ERROR), naming the tenant, the role and the
  * policy id only, never a name, a mask's expression or a row policy's predicate.
  */
object BlankPolicyScopeReport:

  /** The WARN line of every such policy, sorted. */
  def lines(
      roles: List[RbacRole],
      columnPolicies: List[RoleColumnPolicy],
      rowPolicies: List[RoleRowPolicy]
  ): List[String] =
    val byId = roles.map(r => r.id -> r).toMap
    def line(roleId: String, what: String, id: String, blank: List[String]): Option[String] =
      Option.when(blank.nonEmpty)(byId.get(roleId)).flatten.map { r =>
        s"WARN: tenant '${r.tenantId}' role '${r.name}': the $what $id has a blank " +
          s"${blank.mkString(", ")}, which matches no table. Statements of users holding it are " +
          "refused: delete it and create it again with a table name (or '*')."
      }
    (columnPolicies.flatMap(p =>
      line(
        p.roleId,
        "column policy",
        p.id,
        RowPolicyDefinition.blankScopeFields(p.catalogName, p.schemaName, p.tableName) ++
          Option.when(p.columnName == null || p.columnName.trim.isEmpty)("columnName")
      )
    ) ++
      rowPolicies.flatMap(p =>
        line(
          p.roleId,
          "row policy",
          p.id,
          RowPolicyDefinition.blankScopeFields(p.catalogName, p.schemaName, p.tableName)
        )
      )).sorted

  /** [[lines]] of every tenant's roles in `store`. */
  def linesOf(store: ControlPlaneStore): List[String] =
    val roles = store.listTenants().flatMap(t => store.listRoles(t.id))
    val ids   = roles.map(_.id).toSet
    lines(
      roles,
      store.listAllColumnPolicies().filter(p => ids.contains(p.roleId)),
      roles.flatMap(r => store.listRowPolicies(r.id))
    )

  /** Prints [[linesOf]] `store` on stderr. */
  def report(store: ControlPlaneStore): Unit = linesOf(store).foreach(System.err.println)
