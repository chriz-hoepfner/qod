package ai.starlake.quack.boot

import cats.effect.IO

import java.util.concurrent.atomic.AtomicLong
import scala.concurrent.duration.FiniteDuration

/** The leader's boot duties (a single manager's, or the HA leader's at boot or on promotion), in
  * their one order:
  *   1. `bootstrap` (DemoBootstrapHook) writes the store directly, so it precedes `restore`;
  *   2. `restore` loads the store into the supervisor's caches;
  *   3. `provision` (ServeProvisionHook) creates through the supervisor, so it follows `restore`;
  *   4. `initDuckLake`, `discover` and `reconcile` then see what `provision` created: a new
  *      database is initialized and a new pool spawned in the same boot;
  *   5. `seedRevoked` reloads the revoked session ids.
  */
object LeaderDuties:

  def apply(
      bootstrap: IO[Unit],
      restore: IO[Unit],
      provision: IO[Unit],
      initDuckLake: IO[Unit],
      discover: IO[Unit],
      reconcile: IO[Unit],
      seedRevoked: IO[Unit]
  ): IO[Unit] =
    bootstrap *> restore *> provision *> initDuckLake *> discover *> reconcile *> seedRevoked

/** Runs the leader duties once per leadership term. `term` is the replica's current term, None
  * while it follows; a single manager leads in one term for its whole life. A replica that is
  * demoted and wins the lock again is in a new term, so it runs the duties again.
  */
final class LeaderDutiesRunner(term: () => Option[Long]):

  private val dutiesDoneFor = new AtomicLong(0L)

  /** True while this replica leads and the duties have completed for its current term. Leader work
    * that needs what the duties set up (reconcile needs the provisioned pools and the initialized
    * databases) gates on this, not on leadership alone.
    */
  def dutiesDoneForCurrentTerm: Boolean = term().contains(dutiesDoneFor.get())

  /** The leadership is read after `firstTick` (the coordinator's first election), not when this IO
    * is built: a replica that wins the lock in that tick boots as the leader.
    */
  def boot(firstTick: IO[Unit], duties: => IO[Unit], follow: => IO[Unit]): IO[Unit] =
    firstTick *> IO.defer(term() match
      case Some(t) => duties *> IO.delay(dutiesDoneFor.set(t))
      case None    => follow)

  /** The leadership is read on every tick, so a replica promoted between two ticks runs the duties
    * on the next one. A failure of the duties goes to `dutiesFailed` and leaves the term pending,
    * so the next tick retries.
    */
  def refreshLoop(
      duties: => IO[Unit],
      dutiesFailed: Throwable => IO[Unit],
      refresh: IO[Unit],
      period: FiniteDuration
  ): IO[Unit] =
    (promote(duties).handleErrorWith(dutiesFailed) *> refresh *> IO.sleep(period)).foreverM.void

  private def promote(duties: => IO[Unit]): IO[Unit] =
    IO.defer(term() match
      case Some(t) if dutiesDoneFor.get() != t => duties *> IO.delay(dutiesDoneFor.set(t))
      case _                                   => IO.unit)
