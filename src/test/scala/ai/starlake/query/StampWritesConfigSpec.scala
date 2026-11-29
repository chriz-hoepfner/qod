package ai.starlake.query

import com.typesafe.config.ConfigFactory
import org.scalatest.funspec.AnyFunSpec
import org.scalatest.matchers.should.Matchers

class StampWritesConfigSpec extends AnyFunSpec with Matchers:

  it("defaults query-on-demand.stampWrites to true"):
    ConfigFactory.load().getBoolean("query-on-demand.stampWrites") shouldBe true
