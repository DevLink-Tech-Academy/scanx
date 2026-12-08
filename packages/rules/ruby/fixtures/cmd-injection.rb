require "open3"
require "shellwords"

class ToolsController < ApplicationController
  # Kernel system / exec / spawn: the shell command line or an argv entry.
  def kernel
    host = params[:host]
    system("ping -c 1 #{host}") # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    system "ping -c 1 #{host}" # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    system("ping", "-c", "1", host) # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    exec("nslookup #{host}") # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    pid = spawn("traceroute #{host}") # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    Kernel.system("dig #{host}") # expect-finding: rb.cmd-injection  covers: Kernel system / exec / spawn
    pid
  end

  # Hardened: escaped, numeric, literal.
  def kernel_safe
    system("ping -c 1 #{Shellwords.escape(params[:host])}")
    system("ping -c 1 #{params[:host].shellescape}")
    system("ping -c #{params[:count].to_i} localhost")
    system(Shellwords.join(["ping", params[:host]]))
    system("ls", "-l")
  end

  # Backticks and %x{}.
  def subshell
    dir = params[:dir]
    a = `ls #{dir}` # expect-finding: rb.cmd-injection  covers: backticks / %x{}
    b = %x{du -sh #{dir}} # expect-finding: rb.cmd-injection  covers: backticks / %x{}
    c = `ls #{Shellwords.escape(dir)}`
    d = `uptime`
    [a, b, c, d]
  end

  # IO.popen.
  def popen
    IO.popen("grep #{params[:q]} /var/log/app.log").read # expect-finding: rb.cmd-injection  covers: IO.popen
    IO.popen(["grep", params[:q], "/var/log/app.log"]).read # expect-finding: rb.cmd-injection  covers: IO.popen
    IO.popen(["uptime"]).read
  end

  # Open3.
  def open3
    out, _status = Open3.capture2("convert #{params[:file]} out.png") # expect-finding: rb.cmd-injection  covers: Open3
    Open3.popen3("tar xf #{params[:archive]}") # expect-finding: rb.cmd-injection  covers: Open3
    # A call carrying a block still matches the block-less pattern (Task 8a).
    Open3.popen3("tar xf #{params[:archive]}") { |i, o, e, t| t.value } # expect-finding: rb.cmd-injection  covers: Open3
    Open3.popen2("gzip -d #{params[:archive]}") do |i, o, t| # expect-finding: rb.cmd-injection  covers: Open3
      o.read
    end
    Open3.popen3("tar xf archive.tar") { |i, o, e, t| t.value }
    Open3.capture3("convert", params[:file], "out.png") # expect-finding: rb.cmd-injection  covers: Open3
    Open3.capture2e("convert #{Shellwords.escape(params[:file])} out.png")
    out
  end

  # Process.spawn and PTY.spawn.
  def process
    Process.spawn("zip -r out.zip #{params[:dir]}") # expect-finding: rb.cmd-injection  covers: Process.spawn / PTY.spawn
    PTY.spawn("ssh #{params[:host]}") # expect-finding: rb.cmd-injection  covers: Process.spawn / PTY.spawn
    Process.spawn("zip", "-r", "out.zip", "public")
  end

  # Kernel#open with a leading pipe runs a command.
  def kernel_open
    open("| cat #{params[:file]}").read # expect-finding: rb.cmd-injection  covers: Kernel#open pipe
    open("|ls").read
  end
end
