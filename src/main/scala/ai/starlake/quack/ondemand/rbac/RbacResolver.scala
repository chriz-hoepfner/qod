package ai.starlake.quack.ondemand.rbac

import ai.starlake.quack.ondemand.state._

/** In-memory mirror of the SCHEMA-bounded slice of the RBAC graph: roles, groups, role permissions,
  * group-role edges, and group-scoped pool permissions. User-bound state (users themselves,
  * user-role / user-group / user-pool-permission edges) is deliberately NOT cached here -- those
  * live in Postgres and are fetched per-handshake by
  * [[ai.starlake.quack.ondemand.PoolSupervisor.effectiveSetForUser]].
  *
  * Memory footprint is bounded by tenant + schema cardinality (roles per tenant, groups per tenant,
  * permissions per role) rather than org size, so the manager stays light even with millions of
  * users.
  *
  * Reader methods expose the closure operations the spec calls "rolesForGroup" and
  * "permissionsForRoles". The handshake path combines them with the per-user direct edges (read
  * straight from Postgres) to compute the spec's
  * `effective_roles / effective_pools / effective_perms` sets:
  *
  * {{{
  *   effective_roles(U)  = direct_roles(U) ∪ ⋃ roles(g)   for g ∈ groups(U)
  *   effective_pools(U)  = direct_pools(U) ∪ ⋃ pools(g)   for g ∈ groups(U)
  *                         (pool_id NULL matches every pool in tenant)
  *   effective_perms(U)  = ⋃ permissions(r)               for r ∈ effective_roles(U)
  * }}}
  *
  * Superusers (`U.tenant IS NULL`) bypass effective_pools + effective_perms upstream in the
  * handshake; this resolver only answers the tenant-scoped principal questions.
  *
  * The whole graph is one immutable [[RbacGraph]] behind a single volatile reference: `replace`
  * builds the new value and publishes it in one write, and every mutator swaps in an updated copy
  * (writers serialize on this object, so two mutators never lose each other's update). A reader
  * that needs several answers to agree (the effective-set closure) takes [[graph]] once and asks
  * that value; the reader methods here each read the reference once, so two calls may see two
  * generations.
  */
final class RbacResolver:

  @volatile private var current: RbacGraph = RbacGraph.empty

  /** The current generation of the graph, for a caller that resolves a principal against one. */
  def graph: RbacGraph = current

  private def update(f: RbacGraph => RbacGraph): Unit = synchronized { current = f(current) }

  /** Replace the whole graph from a fresh snapshot (boot / reload). Drops everything user-related
    * from the snapshot -- this resolver only mirrors the schema-bounded slice.
    */
  def replace(snap: ControlPlaneSnapshot): Unit =
    val next = RbacGraph.of(snap)
    synchronized { current = next }

  // ---------- mutators (called by the supervisor after a store write) -----

  def putRole(r: RbacRole): Unit   = update(_.withRole(r))
  def putGroup(g: RbacGroup): Unit = update(_.withGroup(g))

  def removeRole(id: String): Unit  = update(_.withoutRole(id))
  def removeGroup(id: String): Unit = update(_.withoutGroup(id))

  def putRolePermission(p: RolePermission): Unit = update(_.withRolePermission(p))
  def removeRolePermission(id: String): Unit     = update(_.withoutRolePermission(id))

  /** Cache the new grant ONLY if it's group-scoped. User-scoped grants are looked up from Postgres
    * on the handshake path.
    */
  def putPoolPermission(p: PoolPermission): Unit =
    if p.groupId.isDefined then update(_.withPoolPermission(p))

  def removePoolPermission(id: String): Unit = update(_.withoutPoolPermission(id))

  def addGroupRoleEdge(groupId: String, roleId: String): Unit =
    update(_.withGroupRoleEdge(groupId, roleId))
  def removeGroupRoleEdge(groupId: String, roleId: String): Unit =
    update(_.withoutGroupRoleEdge(groupId, roleId))

  // ---------- readers (each reads one generation) ---------------------

  def role(id: String): Option[RbacRole]   = current.role(id)
  def group(id: String): Option[RbacGroup] = current.group(id)

  /** All known roles, sorted by name. Used by the REST list endpoints and the per-tenant breakdown
    * filters.
    */
  def allRoles: List[RbacRole]   = current.allRoles
  def allGroups: List[RbacGroup] = current.allGroups

  def rolesForGroup(groupId: String): Set[String] = current.rolesForGroup(groupId)

  /** See [[RbacGraph.rolesByNamesInTenant]]. */
  def rolesByNamesInTenant(tenantId: String, names: Set[String]): Set[String] =
    current.rolesByNamesInTenant(tenantId, names)

  /** See [[RbacGraph.groupsByNamesInTenant]]. */
  def groupsByNamesInTenant(tenantId: String, names: Set[String]): Set[String] =
    current.groupsByNamesInTenant(tenantId, names)

  def permissionsForRoles(roleIds: Set[String]): List[RolePermission] =
    current.permissionsForRoles(roleIds)

  def poolPermissionsForGroup(groupId: String): List[PoolPermission] =
    current.poolPermissionsForGroup(groupId)

/** One generation of the schema-bounded RBAC graph, immutable. [[RbacResolver]] publishes a new
  * value on every change, so a reader holding one value sees a graph that existed at one point in
  * time.
  */
final case class RbacGraph(
    roles: Map[String, RbacRole],
    groups: Map[String, RbacGroup],
    rolePermissions: Map[String, RolePermission],
    // Only group-scoped pool permissions live here. User-scoped grants are fetched from Postgres
    // at handshake time alongside the user's direct user-role / user-group edges.
    poolPermissions: Map[String, PoolPermission],
    // Group-side edges. Forward (group -> set of role ids) is the primary read for the handshake
    // closure; reverse (role -> set of group ids) lets a role deletion drop its edges in
    // O(degree).
    groupToRoles: Map[String, Set[String]],
    roleToGroups: Map[String, Set[String]],
    // groupId -> set of pool-permission ids granted to that group.
    poolGrantsByGroup: Map[String, Set[String]]
):

  // ---------- readers --------------------------------------------------

  def role(id: String): Option[RbacRole]   = roles.get(id)
  def group(id: String): Option[RbacGroup] = groups.get(id)

  def allRoles: List[RbacRole]   = roles.values.toList.sortBy(_.name)
  def allGroups: List[RbacGroup] = groups.values.toList.sortBy(_.name)

  def rolesForGroup(groupId: String): Set[String] =
    groupToRoles.getOrElse(groupId, Set.empty)

  /** Resolve a tenant-scoped set of role NAMES (as a JWT `roles` claim would carry) to the
    * corresponding `qodstate_role.id` set. Names that don't match a known role in the tenant are
    * silently dropped -- callers union the result with the user's local direct roles.
    */
  def rolesByNamesInTenant(tenantId: String, names: Set[String]): Set[String] =
    if names.isEmpty then Set.empty
    else
      roles.values.iterator
        .filter(r => r.tenantId == tenantId && names.contains(r.name))
        .map(_.id)
        .toSet

  /** Same as [[rolesByNamesInTenant]] but for groups -- JWT `groups` claim → `qodstate_group.id`.
    */
  def groupsByNamesInTenant(tenantId: String, names: Set[String]): Set[String] =
    if names.isEmpty then Set.empty
    else
      groups.values.iterator
        .filter(g => g.tenantId == tenantId && names.contains(g.name))
        .map(_.id)
        .toSet

  def permissionsForRoles(roleIds: Set[String]): List[RolePermission] =
    if roleIds.isEmpty then Nil
    else
      rolePermissions.values
        .filter(p => roleIds.contains(p.roleId))
        .toList
        .sortBy(p => (p.catalogName, p.schemaName, p.tableName, p.verb))

  def poolPermissionsForGroup(groupId: String): List[PoolPermission] =
    poolGrantsByGroup
      .getOrElse(groupId, Set.empty)
      .flatMap(poolPermissions.get)
      .toList
      .sortBy(_.id)

  // ---------- updated copies ------------------------------------------

  def withRole(r: RbacRole): RbacGraph   = copy(roles = roles.updated(r.id, r))
  def withGroup(g: RbacGroup): RbacGraph = copy(groups = groups.updated(g.id, g))

  def withoutRole(id: String): RbacGraph =
    val linked = roleToGroups.getOrElse(id, Set.empty)
    copy(
      roles = roles - id,
      rolePermissions = rolePermissions.filter((_, p) => p.roleId != id),
      roleToGroups = roleToGroups - id,
      groupToRoles = linked.foldLeft(groupToRoles)((m, g) => RbacGraph.removeFrom(m, g, id))
    )

  def withoutGroup(id: String): RbacGraph =
    val linked = groupToRoles.getOrElse(id, Set.empty)
    val grants = poolGrantsByGroup.getOrElse(id, Set.empty)
    copy(
      groups = groups - id,
      groupToRoles = groupToRoles - id,
      roleToGroups = linked.foldLeft(roleToGroups)((m, r) => RbacGraph.removeFrom(m, r, id)),
      poolGrantsByGroup = poolGrantsByGroup - id,
      poolPermissions = poolPermissions -- grants
    )

  def withRolePermission(p: RolePermission): RbacGraph =
    copy(rolePermissions = rolePermissions.updated(p.id, p))

  def withoutRolePermission(id: String): RbacGraph =
    copy(rolePermissions = rolePermissions - id)

  /** Adds a group-scoped grant; a user-scoped one is not cached and leaves the graph as it is. */
  def withPoolPermission(p: PoolPermission): RbacGraph =
    p.groupId match
      case None    => this
      case Some(g) =>
        copy(
          poolPermissions = poolPermissions.updated(p.id, p),
          poolGrantsByGroup = RbacGraph.addTo(poolGrantsByGroup, g, p.id)
        )

  def withoutPoolPermission(id: String): RbacGraph =
    poolPermissions.get(id) match
      case None    => this
      case Some(p) =>
        copy(
          poolPermissions = poolPermissions - id,
          poolGrantsByGroup =
            p.groupId.fold(poolGrantsByGroup)(g => RbacGraph.removeFrom(poolGrantsByGroup, g, id))
        )

  /** Records the edge only when both ends are in this graph; the next restore brings an edge the
    * cache could not place from the store.
    */
  def withGroupRoleEdge(groupId: String, roleId: String): RbacGraph =
    if groups.contains(groupId) && roles.contains(roleId) then withEdge(groupId, roleId)
    else this

  def withoutGroupRoleEdge(groupId: String, roleId: String): RbacGraph =
    copy(
      groupToRoles = RbacGraph.removeFrom(groupToRoles, groupId, roleId),
      roleToGroups = RbacGraph.removeFrom(roleToGroups, roleId, groupId)
    )

  private def withEdge(groupId: String, roleId: String): RbacGraph =
    copy(
      groupToRoles = RbacGraph.addTo(groupToRoles, groupId, roleId),
      roleToGroups = RbacGraph.addTo(roleToGroups, roleId, groupId)
    )

object RbacGraph:

  val empty: RbacGraph =
    RbacGraph(Map.empty, Map.empty, Map.empty, Map.empty, Map.empty, Map.empty, Map.empty)

  /** The schema-bounded slice of a snapshot: user-bound rows and user-scoped pool grants are left
    * out. Snapshot edges are taken as stored, as the previous mutable mirror did.
    */
  def of(snap: ControlPlaneSnapshot): RbacGraph =
    val base = RbacGraph(
      roles = snap.roles.iterator.map(r => r.id -> r).toMap,
      groups = snap.groups.iterator.map(g => g.id -> g).toMap,
      rolePermissions = snap.rolePermissions.iterator.map(p => p.id -> p).toMap,
      poolPermissions = Map.empty,
      groupToRoles = Map.empty,
      roleToGroups = Map.empty,
      poolGrantsByGroup = Map.empty
    )
    val withGrants = snap.poolPermissions.foldLeft(base)(_.withPoolPermission(_))
    snap.groupRoles.foldLeft(withGrants)((g, e) => g.withEdge(e.groupId, e.roleId))

  private def addTo(index: Map[String, Set[String]], key: String, v: String) =
    index.updated(key, index.getOrElse(key, Set.empty) + v)

  private def removeFrom(index: Map[String, Set[String]], key: String, v: String) =
    index.get(key) match
      case None    => index
      case Some(s) =>
        val next = s - v
        if next.isEmpty then index - key else index.updated(key, next)
