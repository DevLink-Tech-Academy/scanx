class DownloadsController < ApplicationController
  # File.open / File.new with no mode or a read mode.
  def open_read
    File.open(params[:path]).read # expect-finding: rb.path-traversal  covers: File.open / File.new (read mode)
    File.open("uploads/#{params[:name]}") { |f| f.read } # expect-finding: rb.path-traversal  covers: File.open / File.new (read mode)
    File.new(params[:path], "rb") # expect-finding: rb.path-traversal  covers: File.open / File.new (read mode)
    File.open(params[:path], "r") do |f| # expect-finding: rb.path-traversal  covers: File.open / File.new (read mode)
      f.each_line { |l| l }
    end
  end

  def read_family
    File.read("reports/#{params[:report]}") # expect-finding: rb.path-traversal  covers: File.read family
    File.readlines(params[:path]) # expect-finding: rb.path-traversal  covers: File.read family
    File.binread(params[:path]) # expect-finding: rb.path-traversal  covers: File.read family
    File.foreach(params[:path]) { |line| line } # expect-finding: rb.path-traversal  covers: File.read family
    IO.read(params[:path]) # expect-finding: rb.path-traversal  covers: IO.read family
    IO.readlines(params[:path]) # expect-finding: rb.path-traversal  covers: IO.read family
  end

  def pathname
    Pathname.new(params[:path]).read # expect-finding: rb.path-traversal  covers: Pathname
  end

  def delete_and_move
    File.delete(Rails.root.join("uploads", params[:name])) # expect-finding: rb.path-traversal  covers: File.delete / FileUtils
    FileUtils.rm_rf("tmp/#{params[:dir]}") # expect-finding: rb.path-traversal  covers: File.delete / FileUtils
    FileUtils.mv("tmp/upload.bin", params[:dest]) # expect-finding: rb.path-traversal  covers: File.delete / FileUtils
    File.rename("tmp/a", params[:dest]) # expect-finding: rb.path-traversal  covers: File.delete / FileUtils
  end

  def globbing
    Dir.glob("#{params[:dir]}/*") # expect-finding: rb.path-traversal  covers: Dir.glob
    Dir.entries(params[:dir]) # expect-finding: rb.path-traversal  covers: Dir.glob
  end

  # The "dangerous send_file": a request-chosen file goes back to the client.
  def download
    send_file params[:file] # expect-finding: rb.path-traversal  covers: send_file / send_data
    send_file Rails.root.join("public", "docs", params[:name]), disposition: "inline" # expect-finding: rb.path-traversal  covers: send_file / send_data
    send_data File.read("exports/#{params[:id]}"), filename: "export.csv" # expect-finding: rb.path-traversal  covers: send_file / send_data
  end

  # Hardened: fixed paths, basename, numeric ids, stored attachments, content
  # writes (the path is fixed), a write mode (rb.file-write's).
  def safe
    send_file Rails.root.join("public", "x.pdf")
    send_file Rails.root.join("public", "docs", File.basename(params[:name]))
    send_file @document.file.path
    send_data @report.to_csv, filename: "report-#{params[:id]}.csv"
    File.read(Rails.root.join("config", "settings.yml"))
    File.read("reports/#{params[:id].to_i}.csv")
    File.open(Rails.root.join("log", "app.log")).read
    File.open(File.basename(params[:path])).read
    Dir.glob(Rails.root.join("public", "*.pdf"))
    File.exist?(params[:path])
  end
end
