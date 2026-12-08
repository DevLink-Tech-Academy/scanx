class GreetingsController < ApplicationController
  def show
    fmt = params[:fmt]
    format(fmt, current_user.name) # expect-finding: rb.format-string  covers: Kernel#format / sprintf
    sprintf(params[:fmt], 1, 2) # expect-finding: rb.format-string  covers: Kernel#format / sprintf
    Kernel.format(fmt, 1) # expect-finding: rb.format-string  covers: Kernel#format / sprintf
    params[:fmt] % [current_user.name] # expect-finding: rb.format-string  covers: String#%
  end

  # Hardened: constant format strings; request data only as an argument; a number.
  def show_safe
    format("Hello %s", params[:name])
    sprintf("%05d", params[:n].to_i)
    "Hello %s" % [params[:name]]
    params[:n].to_i % 7
  end
end
