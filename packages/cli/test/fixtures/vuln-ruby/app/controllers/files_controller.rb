class FilesController < ApplicationController
  # Seeded (cross-file): the upload flows into Upload.store, whose shell
  # command line interpolates the client-supplied file name.
  def create
    Upload.store(params[:file])
    head :created
  end

  # Safe twin: Upload.store_safely reduces and escapes the name.
  def create_safely
    Upload.store_safely(params[:file])
    head :created
  end

  # Seeded: a request parameter picks the file to send (rb.path-traversal).
  def show
    send_file params[:path] # seeded: rb.path-traversal
  end

  # Safe twin: the name is reduced to its basename under a fixed directory.
  def show_safely
    send_file Rails.root.join("files", File.basename(params[:path]))
  end
end
