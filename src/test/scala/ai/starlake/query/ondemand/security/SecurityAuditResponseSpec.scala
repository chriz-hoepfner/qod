package ai.starlake.query.ondemand.security

import ai.starlake.query.ondemand.api.SecurityAuditResponse
import ai.starlake.query.ondemand.api.SecurityAuditResponse.given
import ai.starlake.query.ondemand.security.checks.SecurityChecks
import cats.effect.unsafe.implicits.global
import com.typesafe.config.ConfigFactory
import io.circe.syntax.*
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class SecurityAuditResponseSpec extends AnyFlatSpec with Matchers:

  private val Sentinel = "SENTINEL-c0ffee-7d1a"

  "the audit answer" should "never carry a configured secret" in {
    val cfg = ConfigFactory
      .parseString(
        s"""query-on-demand.defaultMetastore.pgPassword = "$Sentinel"
           |query-flightsql.auth.database.password = "$Sentinel"
           |query-on-demand.auth.management.sessionJwtSecret = "$Sentinel"
           |query-on-demand.nodeAuthz.keySecret = "$Sentinel"
           |query-on-demand.managedObjectStore.secretAccessKey = "$Sentinel"
           |query-on-demand.smtp.password = "$Sentinel"
           |query-flightsql.opa.token = "$Sentinel"
           |query-on-demand.userS3.allowedEndpoints = "http://$Sentinel:9000"
           |query-flightsql.tlsEnabled = false
           |${AuditConfig.TrustAuthControlPlane} = false
           |""".stripMargin
      )
      .withFallback(ConfigFactory.load())
    val report = SecurityAudit(
      SecurityChecks.all,
      AuditContext(cfg, StubAuditFacts()),
      "r",
      "v"
    ).run().unsafeRunSync()
    val json = SecurityAuditResponse.of(report).asJson.noSpaces
    report.findings.map(_.id).toSet.size shouldBe SecurityChecks.all.size
    // The plain-http endpoint is a host name, not a secret: the check names it on purpose. Every other
    // sentinel must be absent.
    json.replace(s"http://$Sentinel:9000", "") should not include Sentinel
  }
