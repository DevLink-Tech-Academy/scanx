class UsersController < ApplicationController
  # A privilege key in the strong-parameters allow-list lets the client set it.
  def user_params
    params.require(:user).permit(:email, :admin, :first_name, :password) # expect-finding: rb.role-from-request  covers: permit privilege key
  end

  def member_params
    params.require(:member).permit(:name, :role) # expect-finding: rb.role-from-request  covers: permit privilege key
  end

  # Array-valued privilege keys.
  def team_params
    params.require(:team).permit(:name, role_ids: []) # expect-finding: rb.role-from-request  covers: permit privilege key
    params.require(:user).permit(:name, roles: []) # expect-finding: rb.role-from-request  covers: permit privilege key
    params.permit(:email, admin: []) # expect-finding: rb.role-from-request  covers: permit privilege key
    params.require(:team).permit(:name, tag_ids: [])
  end

  # A privilege attribute assigned from request data.
  def promote
    user = User.find(params[:id])
    user.admin = params[:admin] # expect-finding: rb.role-from-request  covers: privilege attribute write
    @member.role = params[:member][:role] # expect-finding: rb.role-from-request  covers: privilege attribute write
    user.update(role: params[:role]) # expect-finding: rb.role-from-request  covers: privilege keyword write
    user.update_attribute(:is_admin, params[:flag]) # expect-finding: rb.role-from-request  covers: privilege keyword write
    user.save
  end

  # Hardened: ordinary fields only; privileges set from server-side values.
  def safe
    params.require(:user).permit(:name, :email)
    user = User.find(params[:id])
    user.admin = false
    user.role = Role.default_for(current_account)
    user.update(name: params[:name])
    user.update(role: "member")
    policy_scope(User).permit(:admin)
  end
end
