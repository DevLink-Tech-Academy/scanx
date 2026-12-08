class ExportsController < ApplicationController
  def write_family
    File.write("exports/#{params[:name]}", @report.to_csv) # expect-finding: rb.file-write  covers: File.write / binwrite
    File.binwrite(params[:path], request.body.read) # expect-finding: rb.file-write  covers: File.write / binwrite
  end

  # Write / append / read-write modes are this rule's, not rb.path-traversal's.
  def open_write
    File.open(params[:f], "w") { |f| f.write("x") } # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open(params[:f], "w") # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open("logs/#{params[:log]}", "a") do |f| # expect-finding: rb.file-write  covers: File.open (write mode)
      f.puts "entry"
    end
    File.new(params[:f], "wb+") # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open(params[:f], File::WRONLY | File::CREAT) # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open(params[:f], "r+") # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open(params[:f], mode: "w") # expect-finding: rb.file-write  covers: File.open (write mode)
    File.open(params[:f], mode: "a", encoding: "UTF-8") { |f| f.puts("x") } # expect-finding: rb.file-write  covers: File.open (write mode)
  end

  def io_write
    IO.write(params[:path], "data") # expect-finding: rb.file-write  covers: IO.write
  end

  def fileutils
    FileUtils.touch(params[:path]) # expect-finding: rb.file-write  covers: FileUtils.touch / mkdir_p
    FileUtils.mkdir_p("storage/#{params[:tenant]}") # expect-finding: rb.file-write  covers: FileUtils.touch / mkdir_p
  end

  # Hardened: fixed paths (request data only in the content), basename,
  # numeric ids. A read (no mode) is rb.path-traversal's, never this rule's.
  def safe
    File.write(Rails.root.join("tmp", "out.txt"), params[:body])
    File.open(Rails.root.join("log", "audit.log"), "a") { |f| f.puts(params[:msg]) }
    File.write("exports/#{File.basename(params[:name])}", "x")
    FileUtils.mkdir_p("storage/#{params[:tenant_id].to_i}")
    IO.write("tmp/out.txt", params[:body])
    File.open(params[:f]).read # expect-finding: rb.path-traversal
  end
end
