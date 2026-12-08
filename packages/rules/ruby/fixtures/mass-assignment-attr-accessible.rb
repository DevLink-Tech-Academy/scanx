# attr_accessible-era (Rails 3 / the protected_attributes gem): a raw params
# hash is assigned to the model, and the allow-list lives on the model.
class User < ActiveRecord::Base
  attr_accessible :email, :name, :admin # expect-finding: rb.mass-assignment  covers: attr_accessible
  attr_accessible :role, as: :manager # expect-finding: rb.mass-assignment  covers: attr_accessible
  attr_accessible :email, :name
end

class UsersController < ApplicationController
  def create
    @user = User.new(params[:user]) # expect-finding: rb.mass-assignment  covers: attr_accessible
    @user.save
  end

  def update
    @user.update_attributes(params[:user]) # expect-finding: rb.mass-assignment  covers: attr_accessible
    @user.attributes = params[:user] # expect-finding: rb.mass-assignment  covers: attr_accessible
  end

  # Permitted or fixed values.
  def safe
    User.new(name: params[:name])
    User.new(user_params)
    @user.update_attributes(params.require(:user).permit(:name))
    @user.attributes = { name: "x" }
  end
end
