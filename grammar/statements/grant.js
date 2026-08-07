import { comma_list } from "../helpers.js";

export default {

  _grant_statement: $ => choice(
    $.grant,
    $.revoke,
  ),

  grant: $ => prec.left(seq(
    $.keyword_grant,
    $._grant_scope,
    $.keyword_to,
    comma_list($._role_specification, true),
    optional(
      seq(
        $.keyword_with,
        choice($.keyword_grant, $.keyword_admin),
        $.keyword_option,
      ),
    ),
    optional($._granted_by),
  )),

  revoke: $ => prec.left(seq(
    $.keyword_revoke,
    optional(
      seq(
        choice($.keyword_grant, $.keyword_admin),
        $.keyword_option,
        $.keyword_for,
      ),
    ),
    $._grant_scope,
    $.keyword_from,
    comma_list($._role_specification, true),
    optional($._granted_by),
    optional($._drop_behavior),
  )),

  _grant_scope: $ => choice(
    seq($.grant_privileges, $.keyword_on, $.grant_objects),
    comma_list(field('role', $.identifier), true),
  ),

  grant_privileges: $ => choice(
    seq(
      $.keyword_all,
      optional($.keyword_privileges),
      optional($._column_list),
    ),
    comma_list($.grant_privilege, true),
  ),

  grant_privilege: $ => seq(
    choice(
      $.keyword_select,
      $.keyword_insert,
      $.keyword_update,
      $.keyword_delete,
      $.keyword_truncate,
      $.keyword_references,
      $.keyword_trigger,
      $.keyword_maintain,
      $.keyword_usage,
      $.keyword_create,
      $.keyword_connect,
      $.keyword_execute,
      $.keyword_set,
      choice($.keyword_temporary, $.keyword_temp),
      seq($.keyword_alter, $.keyword_system),
    ),
    optional($._column_list),
  ),

  grant_objects: $ => choice(
    seq(
      optional($.keyword_table),
      comma_list($.object_reference, true),
    ),
    seq(
      choice(
        $.keyword_database,
        $.keyword_domain,
        $.keyword_function,
        $.keyword_language,
        $.keyword_parameter,
        $.keyword_procedure,
        $.keyword_routine,
        $.keyword_schema,
        $.keyword_sequence,
        $.keyword_tablespace,
        $.keyword_type,
        seq($.keyword_foreign, $.keyword_data, $.keyword_wrapper),
        seq($.keyword_foreign, $.keyword_server),
      ),
      comma_list($.object_reference, true),
    ),
    seq(
      $.keyword_large,
      $.keyword_object,
      comma_list($.literal, true),
    ),
    seq(
      $.keyword_all,
      choice(
        $.keyword_tables,
        $.keyword_sequences,
        $.keyword_functions,
        $.keyword_procedures,
        $.keyword_routines,
        seq($.keyword_large, $.keyword_objects),
      ),
      $.keyword_in,
      $.keyword_schema,
      comma_list($.identifier, true),
    ),
  ),

  _role_specification: $ => choice(
    seq(optional(choice($.keyword_group, $.keyword_user, $.keyword_role)), field('role', $.identifier)),
    $.keyword_public,
    $.keyword_current_role,
    $.keyword_current_user,
    $.keyword_session_user,
  ),

  _granted_by: $ => seq(
    $.keyword_granted,
    $.keyword_by,
    $._role_specification,
  ),

};
