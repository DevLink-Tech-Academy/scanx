class UsersController < ApplicationController
  # Seeded: request data interpolated into a string-form where.
  def index
    @users = User.where("name = '#{params[:name]}'") # seeded: rb.sql-injection
  end

  # Safe twin: a bound placeholder.
  def index_safely
    @users = User.where("name = ?", params[:name])
  end

  # Seeded: a heredoc SQL body passed to find_by_sql (E1).
  def search
    @users = User.find_by_sql(<<~SQL) # seeded: rb.sql-injection
      SELECT * FROM users WHERE email = '#{params[:email]}'
    SQL
  end

  # Safe twin: the heredoc interpolates a numeric coercion only.
  def search_safely
    @users = User.find_by_sql(<<~SQL)
      SELECT * FROM users WHERE id = #{params[:id].to_i}
    SQL
  end

  # Seeded: the block parameter takes the request array's taint (E2).
  def bulk_destroy
    params[:ids].each { |id| User.where("id = #{id}").destroy_all } # seeded: rb.sql-injection
  end

  # Safe twin: a hash condition.
  def bulk_destroy_safely
    params[:ids].each { |id| User.where(id: id).destroy_all }
  end

  # Seeded: permit! marks every attribute permitted (rb.mass-assignment).
  def create
    @user = User.create(params.require(:user).permit!) # seeded: rb.mass-assignment
  end

  # Safe twin: an explicit allow-list of attributes.
  def update
    @user = User.find(params[:id])
    @user.update(params.require(:user).permit(:name, :email))
  end
end
