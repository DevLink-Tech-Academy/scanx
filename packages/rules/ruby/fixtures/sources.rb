# Shared source set: every source clause feeds the same command sink.
class SourcesController < ApplicationController
  def from_params
    system(params[:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_nested_params
    system(params[:job][:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_permitted_params
    opts = params.require(:job).permit(:cmd)
    system(opts[:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_fetch
    system(params.fetch(:cmd)) # expect-finding: rb.cmd-injection
  end

  def from_request_params
    system(request.params["cmd"]) # expect-finding: rb.cmd-injection
  end

  def from_query_parameters
    system(request.query_parameters["cmd"]) # expect-finding: rb.cmd-injection
  end

  def from_request_parameters
    system(request.request_parameters["cmd"]) # expect-finding: rb.cmd-injection
  end

  def from_path_parameters
    system(request.path_parameters[:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_body
    system(request.body.read) # expect-finding: rb.cmd-injection
  end

  def from_raw_post
    system(request.raw_post) # expect-finding: rb.cmd-injection
  end

  def from_query_string
    system("echo #{request.query_string}") # expect-finding: rb.cmd-injection
  end

  def from_fullpath
    system("echo #{request.fullpath}") # expect-finding: rb.cmd-injection
  end

  def from_url
    system("curl #{request.url}") # expect-finding: rb.cmd-injection
  end

  def from_original_url
    system("curl #{request.original_url}") # expect-finding: rb.cmd-injection
  end

  def from_referer
    system("curl #{request.referer}") # expect-finding: rb.cmd-injection
  end

  def from_referrer
    system("curl #{request.referrer}") # expect-finding: rb.cmd-injection
  end

  def from_user_agent
    system("echo #{request.user_agent}") # expect-finding: rb.cmd-injection
  end

  def from_header
    system(request.headers["X-Cmd"]) # expect-finding: rb.cmd-injection
  end

  def from_env
    system(request.env["HTTP_X_CMD"]) # expect-finding: rb.cmd-injection
  end

  def from_request_cookie
    system(request.cookies["cmd"]) # expect-finding: rb.cmd-injection
  end

  def from_host
    system("ping #{request.host}") # expect-finding: rb.cmd-injection
  end

  def from_host_with_port
    system("curl #{request.host_with_port}") # expect-finding: rb.cmd-injection
  end

  def from_remote_ip
    system("ping #{request.remote_ip}") # expect-finding: rb.cmd-injection
  end

  def from_content_type
    system("echo #{request.content_type}") # expect-finding: rb.cmd-injection
  end

  def from_cookie
    system(cookies[:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_permanent_cookie
    system(cookies.permanent[:cmd]) # expect-finding: rb.cmd-injection
  end

  def from_params_with_default
    cmd = params[:cmd] || "ls"
    system(cmd) # expect-finding: rb.cmd-injection
  end

  # Not sources: the session store and signed / encrypted cookies are written by
  # the server, so the client cannot forge them.
  def from_session
    system(session[:cmd])
  end

  def from_signed_cookie
    system(cookies.signed[:cmd])
  end

  def from_encrypted_cookie
    system(cookies.encrypted[:cmd])
  end

  # Not a source: a local hash that merely looks like request data.
  def from_options(options)
    system(options[:cmd])
  end
end
