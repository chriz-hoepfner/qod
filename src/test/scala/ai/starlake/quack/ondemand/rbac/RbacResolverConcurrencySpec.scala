package ai.starlake.quack.ondemand.rbac

import ai.starlake.quack.ondemand.state._
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.concurrent.atomic.{AtomicBoolean, AtomicInteger, AtomicReference}

/** A principal is resolved against one generation of the RBAC graph. The user holds a direct role
  * carrying a table grant and a group whose role carries a row policy (the policy rows live in the
  * store, keyed by role id, so the graph's part is that the group role is in the closure). While
  * another thread replaces the graph in a loop, no resolution may keep the grant and lose the group
  * role: that is a statement keeping its table grant while its row filter, column deny or mask is
  * gone.
  */
class RbacResolverConcurrencySpec extends AnyFlatSpec with Matchers:

  private val directRole = RbacRole("r-direct", "t-1", "reader")
  private val groupRole  = RbacRole("r-policy", "t-1", "filtered")
  private val group      = RbacGroup("g-1", "t-1", "analysts")
  private val grant      = RolePermission("rp-grant", "r-direct", "*", "*", "orders", "RO")

  // Filler rows widen the window in which a non-atomic replace has restored some maps and not
  // others.
  private val fillerRoles = (1 to 400).map(i => RbacRole(s"r-f$i", "t-1", s"f$i")).toList
  private val fillerPerms =
    fillerRoles.map(r => RolePermission(s"rp-${r.id}", r.id, "*", "*", r.name, "RO"))
  private val fillerGroups = (1 to 400).map(i => RbacGroup(s"g-f$i", "t-1", s"gf$i")).toList

  private val snapshot = ControlPlaneSnapshot(
    roles = directRole :: groupRole :: fillerRoles,
    groups = group :: fillerGroups,
    rolePermissions = grant :: fillerPerms,
    groupRoles = GroupRoleEdge("g-1", "r-policy") ::
      fillerGroups.zip(fillerRoles).map((g, r) => GroupRoleEdge(g.id, r.id))
  )

  /** The closure `computeEffectiveSetForUser` builds, over one graph value. */
  private def resolve(r: RbacResolver): (Boolean, Boolean) =
    val g          = r.graph
    val allRoleIds = Set(directRole.id) ++ g.rolesForGroup(group.id)
    val hasGrant   = g.permissionsForRoles(allRoleIds).exists(_.id == grant.id)
    (hasGrant, allRoleIds.contains(groupRole.id))

  "RbacResolver" should "never resolve a grant without its group-derived policy role during replace" in {
    val r = new RbacResolver()
    r.replace(snapshot)
    resolve(r) shouldBe (true, true)

    val stop     = new AtomicBoolean(false)
    val torn     = new AtomicReference[Option[(Boolean, Boolean)]](None)
    val resolved = new AtomicInteger(0)
    val replacer = new Thread(() => while !stop.get() do r.replace(snapshot))
    val readers  = (1 to 4).map { _ =>
      new Thread(() =>
        while !stop.get() do
          val (hasGrant, hasPolicyRole) = resolve(r)
          resolved.incrementAndGet()
          if hasGrant != hasPolicyRole || !hasGrant then
            torn.compareAndSet(None, Some((hasGrant, hasPolicyRole)))
      )
    }
    replacer.start()
    readers.foreach(_.start())
    Thread.sleep(3000)
    stop.set(true)
    replacer.join()
    readers.foreach(_.join())

    resolved.get() should be > 0
    withClue("a resolution saw (grant, policy role) = ")(torn.get() shouldBe None)
  }

  it should "not lose a concurrent writer's update" in {
    val r = new RbacResolver()
    r.replace(ControlPlaneSnapshot(roles = List(directRole)))
    val writers = (1 to 8).map { w =>
      new Thread(() =>
        (1 to 200).foreach(i =>
          r.putRolePermission(RolePermission(s"rp-$w-$i", "r-direct", "*", "*", s"t$i", "RO"))
        )
      )
    }
    writers.foreach(_.start())
    writers.foreach(_.join())
    r.permissionsForRoles(Set("r-direct")) should have size 1600
  }
