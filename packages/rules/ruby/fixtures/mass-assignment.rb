class AccountsController < ApplicationController
  # permit! marks every key permitted, privilege fields included.
  def create
    @account = Account.new(params.require(:account).permit!) # expect-finding: rb.mass-assignment  covers: permit!
    @account.save
  end

  def update
    attrs = params[:account].permit! # expect-finding: rb.mass-assignment  covers: permit!
    @account.update(attrs)
    params.permit! # expect-finding: rb.mass-assignment  covers: permit!
  end

  # to_unsafe_h strips strong-parameter filtering before a model write.
  def import
    Account.create(params.to_unsafe_h) # expect-finding: rb.mass-assignment  covers: to_unsafe_h
    @account.assign_attributes(params.require(:account).to_unsafe_h) # expect-finding: rb.mass-assignment  covers: to_unsafe_h
    @account.update!(params[:account].to_unsafe_hash) # expect-finding: rb.mass-assignment  covers: to_unsafe_h
    Account.find(params[:id]).update_attributes(params.to_unsafe_h) # expect-finding: rb.mass-assignment  covers: to_unsafe_h
  end

  # Hardened: an explicit allow-list; to_unsafe_h only read, never written to a model.
  def safe
    Account.new(params.require(:account).permit(:name, :email))
    # Rails 4+ without attr_accessible / protected_attributes raises
    # ForbiddenAttributesError on an unpermitted hash: not mass assignment.
    Account.new(params[:account])
    @account.update_attributes(params[:account])
    @account.attributes = params[:account]
    @account.update(account_params)
    Rails.logger.info(params.to_unsafe_h.except(:password).inspect)
    filters = params.to_unsafe_h.slice(:q, :page)
    @accounts = Account.search(filters[:q])
  end

  private

  def account_params
    params.require(:account).permit(:name, :email, :time_zone)
  end
end
