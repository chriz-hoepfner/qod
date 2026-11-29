package ai.starlake.query.edge.rls

/** One definition contract for row-policy writes: the interactive create and both manifest paths
  * (the full import and the RBAC-only import) validate with it before anything is written, and the
  * manifest apply stores the canonical predicate it returns.
  *
  * A catalog, schema or table left blank (after trim) matches no table (`PolicyCoverage.covers`
  * compares names; only "*" is a wildcard), so such a policy would be stored and never apply: the
  * table it was meant to filter would be read unfiltered.
  */
object RowPolicyDefinition:

  /** The scope fields of `catalog`, `schema` and `table` that are blank after trim, in that order.
    */
  def blankScopeFields(catalog: String, schema: String, table: String): List[String] =
    List("catalogName" -> catalog, "schemaName" -> schema, "tableName" -> table)
      .collect { case (name, value) if value == null || value.trim.isEmpty => name }

  /** Right(the canonical predicate) or Left(the reason the definition is refused). */
  def validate(
      catalog: String,
      schema: String,
      table: String,
      predicateSql: String
  ): Either[String, String] =
    val blank = blankScopeFields(catalog, schema, table)
    if blank.nonEmpty then
      Left(
        s"${blank.mkString(", ")} must not be blank: a blank name matches no table (use '*' to match every one)"
      )
    else
      RowPredicateValidator.validate(predicateSql) match
        case RowPredicateValidator.Valid(canonical) => Right(canonical)
        case RowPredicateValidator.Invalid(reason)  => Left(s"invalid predicateSql: $reason")
