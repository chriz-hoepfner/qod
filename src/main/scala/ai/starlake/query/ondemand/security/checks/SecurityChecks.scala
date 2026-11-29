package ai.starlake.query.ondemand.security.checks

import ai.starlake.query.ondemand.security.SecurityCheck

object SecurityChecks:
  val all: List[SecurityCheck] =
    NetworkChecks.all ++ SecretChecks.all ++ IdentityChecks.all ++ NodeDataChecks.all ++ FleetChecks.all
