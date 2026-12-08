class ReportsController < ApplicationController
  rescue_from StandardError do |e|
    render json: { error: e.message, backtrace: e.backtrace }, status: 500 # expect-finding: rb.stacktrace-exposure  covers: Rails render
  end

  def show
    @report = Report.find(params[:id])
  rescue => e
    render plain: e.backtrace.join("\n"), status: 500 # expect-finding: rb.stacktrace-exposure  covers: Rails render
  end

  def export
    Exporter.run
  rescue StandardError => ex
    render html: "<pre>#{ex.full_message}</pre>".html_safe # expect-finding: rb.stacktrace-exposure  covers: Rails render
  end

  def sync
    Sync.run
  rescue => error
    render(json: { trace: error.backtrace.first(10) }) # expect-finding: rb.stacktrace-exposure  covers: Rails render
  end

  # Safe twins: the trace goes to the log; the client gets a generic message.
  def safe
    Sync.run
  rescue => e
    logger.error(e.full_message)
    Rails.logger.error(e.backtrace.join("\n"))
    render json: { error: "internal error" }, status: 500
  end
end

class Api < Sinatra::Base
  error do
    e = env["sinatra.error"]
    halt 500, e.backtrace.join("\n") # expect-finding: rb.stacktrace-exposure  covers: Sinatra halt / body
  end

  get "/jobs" do
    Job.all.to_json
  rescue => e
    body e.full_message # expect-finding: rb.stacktrace-exposure  covers: Sinatra halt / body
  end

  get "/safe" do
    Job.all.to_json
  rescue => e
    logger.warn(e.backtrace.join("\n"))
    halt 500, "internal error"
  end
end
