package ai.starlake.query.edge.authz

import ai.starlake.query.model.PoolKey
import ai.starlake.query.ondemand.rbac.EffectiveSet
import ai.starlake.query.ondemand.state.{RbacGroup, RbacUser, RoleRowPolicy}
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class NodeRowPolicySpec extends AnyFlatSpec with Matchers:
  private val user = RbacUser("u-1", Some("acme"), "O'Brien", "user")
  private def effective(predicate: String): EffectiveSet =
    EffectiveSet(
      user,
      Nil,
      List(RbacGroup("g-1", "acme", "sales")),
      Nil,
      Nil,
      rowPolicies = List(RoleRowPolicy("rp-1", "r-1", "*", "main", "docs", predicate))
    )
  private def principal(predicate: String): NodePrincipal =
    NodePrincipal.of(Some(effective(predicate)), PoolKey("acme", "db", "bi"), DecidePurpose.Live)

  "native row policies" should "use escaped user and list literals from the authenticated snapshot" in {
    NodeRowPolicy.of(
      principal("owner = ${user} AND team IN (${groups}) AND tenant = ${tenantId}")
    ) shouldBe
      List(
        NodeRowPolicy(
          "rp-1",
          "*",
          "main",
          "docs",
          "owner = 'O''Brien' AND team IN ('sales') AND tenant = 'acme'"
        )
      )
  }

  it should "carry a scoped refusal for invalid stored tokens" in {
    NodeRowPolicy
      .of(principal("owner IS DISTINCT FROM ${usr}"))
      .head
      .sql shouldBe NodeRowPolicy.InvalidPredicate
  }

  it should "carry a scoped refusal for oversized identity expansion" in {
    val e = effective("owner IN (${groups})").copy(groups =
      (1 to 2000).map(i => RbacGroup(s"g-$i", "acme", "x" * 100)).toList
    )
    val p = NodePrincipal.of(Some(e), PoolKey("acme", "db", "bi"), DecidePurpose.Live)
    NodeRowPolicy.of(p).head.sql shouldBe NodeRowPolicy.InvalidPredicate
  }

  it should "carry no policies for privileged or unbound principals" in {
    NodeRowPolicy.of(NodePrincipal.System) shouldBe Nil
    NodeRowPolicy.of(NodePrincipal.Unbound) shouldBe Nil
    NodeRowPolicy.of(principal("id=1").copy(superuser = true)) shouldBe Nil
  }

  it should "sign and read back policy scope and SQL in the session handle" in {
    val p      = principal("owner = ${user}")
    val secret = "test-secret"
    val rows   = NodeRowPolicy.of(p)
    val minted = NodeHandles.mint(
      secret,
      "node-1",
      "http://localhost:1",
      p,
      "acme/db/bi",
      policyVersion = 1,
      ctx = NodeHandles.contextDigest(p.context),
      creds = "",
      path = "memory.main",
      readOnly = Set.empty,
      nowMs = 1000,
      rowPolicies = rows
    )
    NodeHandles
      .verify(minted.text, NodeHandles.nodeKey(secret, "node-1"), "node-1", 1000)
      .toOption
      .get
      .rowPolicies shouldBe rows
    NodeHandles
      .verify(minted.text.replace('A', 'B'), NodeHandles.nodeKey(secret, "node-1"), "node-1", 1000)
      .isLeft shouldBe true
  }

  it should "sign row policies by default and omit them only when the kill switch is off" in {
    val pool = PoolKey("acme", "db", "bi")
    val node = ai.starlake.query.model.RunningNode(
      "node-1",
      pool,
      ai.starlake.query.model.Role.Dual,
      "127.0.0.1",
      1,
      "t",
      None,
      None,
      java.time.Instant.EPOCH
    )
    val secret  = "test-secret"
    val p       = principal("owner = ${user}")
    val enabled = new NodeKeys(
      secret,
      "r",
      clock = () => 1000L,
      versions = PolicyVersions.zero,
      readOnlyCatalogs = ReadOnlyCatalogs.none
    )
    val disabled = new NodeKeys(
      secret,
      "r",
      clock = () => 1000L,
      versions = PolicyVersions.zero,
      readOnlyCatalogs = ReadOnlyCatalogs.none,
      rowPoliciesEnabled = false
    )
    def rows(keys: NodeKeys): List[NodeRowPolicy] =
      val handle = NodeHandles
        .verify(
          keys.handle(node, p),
          keys.key(node.nodeId),
          node.nodeId,
          1000L
        )
        .toOption
        .get
      if handle.policyBundle.isEmpty then Nil
      else
        keys.policyBundles
          .page(handle.policyBundle, 0)
          .get
          .hcursor
          .get[List[NodeRowPolicy]]("policies")
          .toOption
          .get
    rows(enabled) shouldBe NodeRowPolicy.of(p)
    rows(disabled) shouldBe Nil
  }

  it should "bound policy counts and the expanded UTF-8 predicate size" in {
    NodeRowPolicy.valid(NodeRowPolicy("p", "*", "*", "t", "é" * 32769)) shouldBe false
    NodeRowPolicy.valid(NodeRowPolicy("p", "*", "*", "t", "")) shouldBe false
  }

  it should "leave native reads to the node while retaining the protected-write guard" in {
    val catalog = new ai.starlake.query.edge.cls.ColumnCatalog.MapCatalog()
    val native  = new ai.starlake.query.edge.policy.ProtectedWriteGuard(
      catalog,
      clsEnabled = false,
      rlsEnabled = true
    )
    val e   = effective("owner = ${user}")
    val ctx =
      ai.starlake.query.edge.cls.SchemaContext(Some("memory"), Some("main"), Set.empty, None)
    import ai.starlake.query.edge.policy.GuardOutcome
    import ai.starlake.query.model.StatementKind
    native.check(
      "SELECT * FROM query_table('docs')",
      StatementKind.Select,
      e,
      ctx
    ) shouldBe GuardOutcome.Allow
    native.check("DELETE FROM docs", StatementKind.Dml, e, ctx) shouldBe a[GuardOutcome.Deny]
  }

  it should "fill a restricted token's predicates from its owner's roles (audit finding 3)" in {
    import ai.starlake.query.ondemand.auth.TokenRestriction
    import ai.starlake.query.ondemand.rbac.Attenuation
    import ai.starlake.query.ondemand.state.RbacRole
    val reader    = RbacRole("r-1", "acme", "reader")
    val embargoed = RbacRole("r-2", "acme", "embargoed")
    val owner     = effective("'embargoed' NOT IN (${roles})").copy(roles = List(reader, embargoed))
    val token     = TokenRestriction.Unrestricted.copy(roles = Some(Set("reader")))
    val pool      = PoolKey("acme", "db", "bi")
    // As the handshake and RoutedExecutor hand it on: already narrowed, restriction on the set.
    val narrowed = Attenuation.attenuatedBy(owner, token)
    narrowed.roles shouldBe List(reader)
    val asToken  = NodePrincipal.of(Some(narrowed), pool, DecidePurpose.Live)
    val asOwner  = NodePrincipal.of(Some(owner), pool, DecidePurpose.Live)
    val ownerSql = "'embargoed' NOT IN ('reader', 'embargoed')"
    NodeRowPolicy.of(asOwner).map(_.sql) shouldBe List(ownerSql)
    NodeRowPolicy.of(asToken).map(_.sql) shouldBe List(ownerSql)
    // The snapshot cache keys the filled identity: a token whose owner held other roles (the same
    // narrowed set and restriction) never reads another owner's prepared predicates.
    val other   = Attenuation.attenuatedBy(owner.copy(roles = List(reader)), token)
    val asOther = NodePrincipal.of(Some(other), pool, DecidePurpose.Live)
    NodeHandles.contextDigest(asOther.context) should not be NodeHandles.contextDigest(
      asToken.context
    )
    val snapshots = new NodePolicySnapshots()
    snapshots.of(asToken, "ctx", 1L, true, false).rows.map(_.sql) shouldBe List(ownerSql)
    snapshots.of(asOther, "ctx", 1L, true, false).rows.map(_.sql) shouldBe
      List("'embargoed' NOT IN ('reader')")
  }
