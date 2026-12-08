Rails.application.routes.draw do
  get "users", to: "users#index"
  get "users/search", to: "users#search"
  post "users", to: "users#create"
  patch "users/:id", to: "users#update"
  delete "users", to: "users#bulk_destroy"
  post "files", to: "files#create"
  get "files", to: "files#show"
  get "admin/login", to: "admin#login"
  root to: "users#index"
end
