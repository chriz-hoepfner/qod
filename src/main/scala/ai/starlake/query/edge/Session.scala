package ai.starlake.query.edge

import ai.starlake.query.model.PoolKey

final case class Session(
    connectionId: String,
    user: String,
    poolKey: PoolKey,
    pinnedNodeId: Option[String],
    txOpen: Boolean
)
