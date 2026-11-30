package ai.starlake.quack.boot

import cats.effect.IO
import cats.effect.unsafe.implicits.global
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.{AtomicInteger, AtomicReference}
import scala.collection.mutable.ListBuffer
import scala.concurrent.duration.DurationInt

/** The leader's boot duties run in one order: serve provisioning after the supervisor has loaded
  * the store, and before DuckLake init, pod discovery and reconcile, so what it creates is
  * initialized and spawned in the same boot.
  */
class LeaderDutiesSpec extends AnyFlatSpec with Matchers:

  "LeaderDuties" should "run serve provisioning after restore and before reconcile" in {
    val ran                          = ListBuffer.empty[String]
    def duty(name: String): IO[Unit] = IO(ran += name).void
    LeaderDuties(
      bootstrap = duty("bootstrap"),
      restore = duty("restore"),
      provision = duty("provision"),
      initDuckLake = duty("initDuckLake"),
      discover = duty("discover"),
      reconcile = duty("reconcile"),
      seedRevoked = duty("seedRevoked")
    ).unsafeRunSync()
    ran.toList shouldBe List(
      "bootstrap",
      "restore",
      "provision",
      "initDuckLake",
      "discover",
      "reconcile",
      "seedRevoked"
    )
  }

  "LeaderDutiesRunner.boot" should "run the duties when the first tick wins the lock" in {
    val term     = new AtomicReference[Option[Long]](None)
    val runner   = new LeaderDutiesRunner(() => term.get)
    val duties   = new AtomicInteger
    val follower = new AtomicInteger
    runner
      .boot(
        firstTick = IO(term.set(Some(1L))),
        duties = IO(duties.incrementAndGet()).void,
        follow = IO(follower.incrementAndGet()).void
      )
      .unsafeRunSync()
    (duties.get, follower.get, runner.dutiesDoneForCurrentTerm) shouldBe (1, 0, true)
  }

  it should "boot as a follower when another replica holds the lock" in {
    val runner   = new LeaderDutiesRunner(() => None)
    val duties   = new AtomicInteger
    val follower = new AtomicInteger
    runner
      .boot(IO.unit, IO(duties.incrementAndGet()).void, IO(follower.incrementAndGet()).void)
      .unsafeRunSync()
    (duties.get, follower.get, runner.dutiesDoneForCurrentTerm) shouldBe (0, 1, false)
  }

  "LeaderDutiesRunner.refreshLoop" should "run the duties once, after a follower is promoted" in {
    val term   = new AtomicReference[Option[Long]](None)
    val runner = new LeaderDutiesRunner(() => term.get)
    val duties = new AtomicInteger
    val ticks  = new AtomicInteger
    refreshing(runner, IO(duties.incrementAndGet()).void, ticks) {
      awaitTicks(ticks, 3)
      duties.get shouldBe 0
      term.set(Some(1L))
      awaitTicks(ticks, ticks.get + 3)
      duties.get shouldBe 1
      runner.dutiesDoneForCurrentTerm shouldBe true
    }
  }

  it should "not run the duties again in the term that ran them at boot" in {
    val term   = new AtomicReference[Option[Long]](None)
    val runner = new LeaderDutiesRunner(() => term.get)
    val duties = new AtomicInteger
    val ticks  = new AtomicInteger
    runner
      .boot(IO(term.set(Some(1L))), IO(duties.incrementAndGet()).void, IO.unit)
      .unsafeRunSync()
    refreshing(runner, IO(duties.incrementAndGet()).void, ticks) {
      awaitTicks(ticks, 3)
      duties.get shouldBe 1
    }
  }

  it should "run the duties again when the replica leads again after a demotion" in {
    val term   = new AtomicReference[Option[Long]](Some(1L))
    val runner = new LeaderDutiesRunner(() => term.get)
    val duties = new AtomicInteger
    val ticks  = new AtomicInteger
    refreshing(runner, IO(duties.incrementAndGet()).void, ticks) {
      awaitTicks(ticks, 2)
      term.set(None)
      awaitTicks(ticks, ticks.get + 2)
      runner.dutiesDoneForCurrentTerm shouldBe false
      term.set(Some(2L))
      awaitTicks(ticks, ticks.get + 2)
      duties.get shouldBe 2
    }
  }

  it should "run the duties again when the lock is lost and won back between two ticks" in {
    val term   = new AtomicReference[Option[Long]](Some(1L))
    val runner = new LeaderDutiesRunner(() => term.get)
    val duties = new AtomicInteger
    val ticks  = new AtomicInteger
    refreshing(runner, IO(duties.incrementAndGet()).void, ticks) {
      awaitTicks(ticks, 2)
      term.set(Some(2L))
      awaitTicks(ticks, ticks.get + 2)
      duties.get shouldBe 2
    }
  }

  it should "report the duties done only once they completed for the current term" in {
    val term     = new AtomicReference[Option[Long]](Some(1L))
    val runner   = new LeaderDutiesRunner(() => term.get)
    val started  = new AtomicInteger
    val releases = Vector(new CountDownLatch(1), new CountDownLatch(1))
    val duties   = IO.defer {
      val attempt = started.getAndIncrement()
      IO.interruptible(releases(attempt).await())
    }
    val ticks = new AtomicInteger
    refreshing(runner, duties, ticks) {
      await("the duties of term 1 to start")(started.get == 1)
      runner.dutiesDoneForCurrentTerm shouldBe false
      releases(0).countDown()
      awaitTicks(ticks, 1)
      runner.dutiesDoneForCurrentTerm shouldBe true
      term.set(Some(2L))
      await("the duties of term 2 to start")(started.get == 2)
      runner.dutiesDoneForCurrentTerm shouldBe false
      releases(1).countDown()
      awaitTicks(ticks, ticks.get + 1)
      runner.dutiesDoneForCurrentTerm shouldBe true
    }
  }

  it should "retry the duties on the next tick when they fail" in {
    val runner   = new LeaderDutiesRunner(() => Some(1L))
    val attempts = new AtomicInteger
    val failures = new AtomicInteger
    val ticks    = new AtomicInteger
    val duties   = IO {
      if attempts.incrementAndGet() == 1 then throw new RuntimeException("store unavailable")
    }
    runner
      .refreshLoop(duties, _ => IO(failures.incrementAndGet()).void, tick(ticks), 5.millis)
      .background
      .use(_ =>
        IO.blocking {
          awaitTicks(ticks, 4)
          (attempts.get, failures.get, runner.dutiesDoneForCurrentTerm) shouldBe (2, 1, true)
        }
      )
      .unsafeRunSync()
  }

  private def tick(ticks: AtomicInteger): IO[Unit] = IO(ticks.incrementAndGet()).void

  private def refreshing(runner: LeaderDutiesRunner, duties: IO[Unit], ticks: AtomicInteger)(
      check: => Unit
  ): Unit =
    runner
      .refreshLoop(duties, IO.raiseError, tick(ticks), 5.millis)
      .background
      .use(_ => IO.blocking(check))
      .unsafeRunSync()

  private def awaitTicks(ticks: AtomicInteger, n: Int): Unit =
    await(s"$n refresh ticks")(ticks.get >= n)

  private def await(what: String)(cond: => Boolean): Unit =
    val deadlineNs = System.nanoTime() + 10_000_000_000L
    while !cond && System.nanoTime() < deadlineNs do Thread.sleep(2)
    withClue(s"waited 10 s for $what: ")(cond shouldBe true)
