# vuln-ruby fixture

A tiny, deliberately vulnerable Rails app, written for scanx, not derived from
any third-party app. No code is copied from RailsGoat or any other project; each
file holds only the minimal vulnerable idiom for a known flow class, next to a
safe twin. It is used by `packages/cli/test/vuln-ruby.e2e.test.ts` to prove
`scanx scan --analyzers sast` catches the Ruby pack's flows end to end, with an
exact `(ruleId, file, line)` list.

## Seeded findings

Each vulnerable line carries a `# seeded: <rule-id>` comment.

- `app/controllers/users_controller.rb`
  - `index`: string-form `where("name = '#{params[:name]}'")` (`rb.sql-injection`).
  - `search`: a heredoc SQL body passed to `find_by_sql(<<~SQL)` (`rb.sql-injection`;
    the heredoc body is a detached operand, E1).
  - `bulk_destroy`: `params[:ids].each { |id| User.where("id = #{id}") ... }`
    (`rb.sql-injection`; the block parameter takes the request array's taint, E2).
  - `create`: `params.require(:user).permit!` (`rb.mass-assignment`).
- `app/controllers/application_controller.rb`: `Marshal.load` of a plain cookie
  (`rb.deserialization`).
- `app/controllers/admin_controller.rb`: `redirect_to params[:next]` (`rb.open-redirect`).
- `app/controllers/files_controller.rb`: `send_file params[:path]` (`rb.path-traversal`).
- **Cross-file**: `FilesController#create` calls `Upload.store(params[:file])`;
  in `app/models/upload.rb`, `Upload.store` writes to
  `"#{dir}/#{file.original_filename}"` (`rb.file-upload-path`, intra-file: its
  source is the upload's client name) and runs `system("convert #{path}")`
  (`rb.cmd-injection`, interprocedural: tainted from the controller's
  `params[:file]`, trace spliced across both files).
- `config/initializers/session_store.rb`: `session_store ... httponly: false`
  (`rb.insecure-cookie`).
- `config/secrets.yml`: a literal production `secret_key_base` (`iac.rails-secret`).

## Safe twins

Each seeded flow has a hardened counterpart in the same file that must stay
silent: a bound `where` placeholder, a heredoc interpolating `.to_i` only, a
hash condition inside the same `each` block, an explicit `permit(...)`
allow-list, `JSON.parse` of the same cookie, `url_from(params[:next])`,
`send_file` of a `File.basename` under a fixed directory, `Upload.store_safely`
(basename name, `Shellwords.escape`d command line), SameSite=Lax cookies, and
`secret_key_base` values that are a throwaway test value or read from the
environment (`<%= ENV["SECRET_KEY_BASE"] %>`).

`config/routes.rb` carries no seeded flow.
