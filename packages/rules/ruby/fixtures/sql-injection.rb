class UsersController < ApplicationController
  # ActiveRecord query methods: a string condition built from request data.
  def search
    User.where("name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.where(params[:q]) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.order(params[:sort]) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.where.not("role = '#{params[:role]}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.select("id, #{params[:col]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.joins("LEFT JOIN t ON t.k = #{params[:k]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.group(params[:g]).having("count(*) > #{params[:n]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.pluck(params[:col]) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.exists?("name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.find_by("token = '#{params[:t]}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.calculate(:sum, params[:col]) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.update_all("admin = #{params[:admin]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.delete_by("id = #{params[:id]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.from("users WHERE #{params[:w]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.where(["name = '#{params[:name]}'"]) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
  end

  def find_by_sql_forms
    name = params[:name]
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    User.find_by_sql(query) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.count_by_sql("SELECT count(*) FROM users WHERE name = '#{name}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
  end

  # Heredoc SQL: the body is a detached statement the taint walk follows.
  def heredoc_sql
    User.find_by_sql(<<~SQL) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
      SELECT * FROM users WHERE name = '#{params[:name]}'
    SQL
    stmt = <<~SQL
      SELECT * FROM users WHERE id = #{params[:id]}
    SQL
    User.find_by_sql(stmt) # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
  end

  # Hardened: hash / keyword conditions, bound placeholders, numeric coercion,
  # sanitize_sql and literal SQL.
  def search_safe
    User.where(id: params[:id])
    User.where(:id => params[:id])
    User.where("id" => params[:id])
    User.where({ name: params[:name] })
    User.find_by(auth_token: params[:token])
    User.where("id = ?", params[:id])
    User.where(["name = ?", params[:name]])
    User.where("name = :n", n: params[:name])
    User.where("id = #{params[:id].to_i}")
    User.order("created_at #{Integer(params[:n])}")
    User.where(User.sanitize_sql_array(["name = '%s'", params[:name]]))
    User.where(sanitize_sql_like(params[:q]))
    User.find_by_sql(["SELECT * FROM users WHERE name = ?", params[:name]])
    User.find_by_sql(<<~SQL)
      SELECT * FROM users WHERE id = #{params[:id].to_i}
    SQL
    User.order(:created_at)
    User.exists?(id: params[:id])
  end

  # Hardened (review S1): strong-parameter hashes, a hash splat, a keyword with
  # no space, and the array form whose SQL text is held in a variable.
  def hash_conditions_safe
    User.where(params.require(:user).permit(:name, :email))
    User.where(params.permit(:name).to_h)
    User.where(params.slice(:name, :email))
    User.where(**search_opts(params))
    User.where(id:params[:id])
    sql_text = "SELECT * FROM users WHERE id = ?"
    User.find_by_sql([sql_text, params[:id]])
  end

  # Hardened (review S2): query-method names on receivers that are not models.
  def generic_receivers_safe
    File.exists?(params[:path])
    $redis.exists?(params[:k])
    lock_manager.lock(params[:res], 2000)
    mail.from(params[:email])
    Benefits.calculate(:total, params[:amount])
    IO.select([params[:io]])
  end

  # The same names on a model or a query chain still fire.
  def model_receivers
    User.where(active: true).select("id, #{params[:col]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.active.exists?("name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    User.where(id: 1).lock("FOR UPDATE #{params[:mode]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
    Admin::User.from("users WHERE #{params[:w]}") # expect-finding: rb.sql-injection  covers: ActiveRecord query methods
  end

  # Review S3: instance- and global-variable connections.
  def ivar_connections
    @db.execute("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: sqlite3
    @conn.exec("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: pg
    @client.query("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: mysql2
    $db.run("DELETE FROM users WHERE id = #{params[:id]}") # expect-finding: rb.sql-injection  covers: Sequel
    @client.query("SELECT * FROM users WHERE name = '#{@client.escape(params[:name])}'")
  end

  # ActiveRecord raw connection.
  def raw_connection
    q = params[:q]
    ActiveRecord::Base.connection.execute("SELECT * FROM t WHERE q = '#{q}'") # expect-finding: rb.sql-injection  covers: ActiveRecord raw connection
    ActiveRecord::Base.connection.select_all("SELECT * FROM t WHERE q = '#{q}'") # expect-finding: rb.sql-injection  covers: ActiveRecord raw connection
    User.connection.exec_query("SELECT * FROM t WHERE q = '#{q}'") # expect-finding: rb.sql-injection  covers: ActiveRecord raw connection
    User.connection.select_value("SELECT id FROM t WHERE q = '#{q}'") # expect-finding: rb.sql-injection  covers: ActiveRecord raw connection
    User.connection.exec_update("UPDATE t SET q = '#{q}'") # expect-finding: rb.sql-injection  covers: ActiveRecord raw connection
  end

  # Hardened: quoted value; bound values; an unrelated execute.
  def raw_connection_safe
    conn = ActiveRecord::Base.connection
    conn.execute("SELECT * FROM t WHERE q = #{conn.quote(params[:q])}")
    conn.exec_query("SELECT * FROM t WHERE q = $1", "sql", [params[:q]])
    ImportJob.new.execute(params[:q])
  end

  # Arel.sql.
  def arel
    User.order(Arel.sql(params[:sort])) # expect-finding: rb.sql-injection  covers: Arel.sql
    User.order(Arel.sql("name"))
  end

  # Sequel.
  def sequel
    DB["SELECT * FROM users WHERE name = '#{params[:name]}'"].all # expect-finding: rb.sql-injection  covers: Sequel
    DB.run("DELETE FROM users WHERE id = #{params[:id]}") # expect-finding: rb.sql-injection  covers: Sequel
    DB.fetch("SELECT * FROM users WHERE name = '#{params[:name]}'").all # expect-finding: rb.sql-injection  covers: Sequel
    DB[:users].where(Sequel.lit("name = '#{params[:name]}'")) # expect-finding: rb.sql-injection  covers: Sequel
  end

  # Hardened: placeholders and dataset filters; a hash lookup is not a dataset.
  def sequel_safe
    DB["SELECT * FROM users WHERE name = ?", params[:name]].all
    DB[:users].where(name: params[:name]).all
    DB.fetch("SELECT * FROM users WHERE name = ?", params[:name]).all
    settings = {}
    settings[params[:key]]
  end

  # pg.
  def pg
    conn = PG.connect(dbname: "app")
    conn.exec("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: pg
    conn.async_exec("SELECT * FROM users WHERE id = #{params[:id]}") # expect-finding: rb.sql-injection  covers: pg
    conn.exec_params("SELECT * FROM users WHERE name = $1", [params[:name]])
  end

  # mysql2.
  def mysql2
    client = Mysql2::Client.new(host: "db")
    client.query("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: mysql2
    client.query("SELECT * FROM users WHERE name = '#{client.escape(params[:name])}'")
  end

  # sqlite3.
  def sqlite3
    db = SQLite3::Database.new("app.db")
    db.execute("SELECT * FROM users WHERE name = '#{params[:name]}'") # expect-finding: rb.sql-injection  covers: sqlite3
    db.execute("SELECT * FROM users WHERE name = ?", [params[:name]])
  end
end
