require "sinatra"

class SessionsController < ApplicationController
  def create
    redirect_to params[:return_to] # expect-finding: rb.open-redirect  covers: redirect_to
    redirect_to(params[:next] || root_path) # expect-finding: rb.open-redirect  covers: redirect_to
    redirect_to request.referer, notice: "Signed in" # expect-finding: rb.open-redirect  covers: redirect_to
    redirect_to "https://#{params[:host]}/welcome" # expect-finding: rb.open-redirect  covers: redirect_to
  end

  def back
    redirect_back(fallback_location: params[:fallback]) # expect-finding: rb.open-redirect  covers: redirect_back
    redirect_back_or_to params[:return_to] # expect-finding: rb.open-redirect  covers: redirect_back_or_to
  end

  # The application explicitly allows another host: reported whatever the
  # Rails defaults say (rb.open-redirect-other-host, not vetoed).
  def other_host
    redirect_to params[:u], allow_other_host: true # expect-finding: rb.open-redirect-other-host  covers: allow_other_host: true
  end

  # Hardened: route helpers (same host), url_from, records, fixed relative
  # paths, numeric ids, message keywords.
  def safe
    redirect_to root_url(url: request.fullpath)
    redirect_to root_path
    redirect_to @user
    redirect_to user_path(params[:id])
    redirect_to main_app.dashboard_url(tab: params[:tab])
    redirect_to url_from(params[:return_to]) || root_path
    redirect_to "/dashboard?tab=#{params[:tab]}"
    redirect_to "https://www.example.com/search?q=#{params[:q]}"
    redirect_to action: :show, id: params[:id]
    redirect_to root_path, notice: params[:msg]
    redirect_back(fallback_location: root_path)
    redirect_to "/items/#{params[:id].to_i}"
  end

  # Records found or built from request data route to this host.
  def records
    @user = User.find(params[:id])
    redirect_to @user
    user = User.find_by(id: params[:id])
    redirect_to [:admin, user]
    redirect_to User.find_by!(slug: params[:slug])
    @post = Post.new(params[:post])
    redirect_to @post if @post.save
    @comment = Comment.find(params[:comment_id])
    redirect_to @comment.post
    redirect_to Post.create(title: params[:title])
    redirect_to url_for(page: params[:page])
    redirect_to url_for(params.permit(:page).merge(only_path: true))
    redirect_to "#{request.base_url}/x?page=#{params[:page]}"
    redirect_to request.path + "?page=#{params[:page]}"
  end

  def url_for_host
    redirect_to url_for(host: params[:host], controller: "home") # expect-finding: rb.open-redirect  covers: redirect_to
    redirect_to params.merge(only_path: false) # expect-finding: rb.open-redirect  covers: redirect_to
  end
end

get "/go" do
  redirect params[:to] # expect-finding: rb.open-redirect  covers: Sinatra redirect
end

get "/home" do
  redirect to("/")
end
